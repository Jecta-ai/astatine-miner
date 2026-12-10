# Next Testnet Release Preparation (unreleased branch work — no publish, no tag)

This document records what a future Testnet release cut from the
`feature/bounded-real-sessions` line (or its successor) MUST contain
before any maintainer runs a publish procedure. It authorizes nothing:
no publish, no tag, no `main` merge, no artifact distribution. Every
item below is a pre-publish gate; a skipped gate fails the release.

## 1. Distinct next-Testnet version identity

- The next Testnet release uses a NEW version string that does not reuse
  `0.1.0-testnet.9` (e.g. `0.1.0-testnet.10`; the exact number is chosen
  at cut time and recorded here by amendment). Banner-identical reuse of
  `.9` is forbidden: the Kit distinguishes bounded-capable builds by
  advertisement, never by banner, and a reused banner would silently
  inherit `.9` trust.
- The release commit is the exact cut commit (full 40-hex SHA recorded in
  the release notes at cut time). No `-dirty` trees, no uncommitted
  `src/bounded.rs`-style additions: the tree must be clean at tag time.
- `src/cli.rs` `--version` output, `capabilities --json`
  `miner_version`, and the tag string `v{version}` must all agree
  (the Kit verifier checks `tag == v{version}` exactly).

## 2. `bounded_run` capability advertisement (required)

- `capabilities --json` MUST advertise operation id `bounded_run` with
  `"availability": "operator_only"` and access
  `spending:true`, `interactive:"required"`,
  `wallet_unlock:"controlling_terminal_when_signing"`,
  `spending_confirmation:"conditional"`,
  `authorization:"persisted_policy_or_interactive_confirmation"`,
  `network:"rpc"`, `network_scope` naming the verified Testnet mining
  deployment, `wallet:"public_address"`, `local_state:"read_write"`,
  `explicit_output_file:true`, `future_authority:false`.
- Any deviation fails closed in Kit negotiation (`incompatible_capabilities`
  with the specific reason); the published `.9` predates these flags and
  shares only the banner, so absence vetoes.
- CLI surface: `--max-duration-secs` (60..=86400),
  `--max-spend-inj` (floored to cents, `<=` configured ceiling,
  `approved=min(max-spend,ceiling)`), `--output-json` (sessions-v1
  report destination). `compute_only` + any bounded flag is rejected.

## 3. Machine-interface contract (reviewed, versioned)

- Machine interface version is `1` (`MACHINE_INTERFACE_VERSION` in the
  Kit; `EXPECTED_SCHEMA`/`EXPECTED_SCHEMA_VERSION` for
  `astatine-capabilities-v1`). A future interface bump needs its own
  review on both sides before any release advertises it.
- `ASTATINE_WALLET_UNLOCK_COMPLETE` (exact line, stderr, bounded runs
  only, after successful interactive unlock): the Kit daemon matches it
  byte-for-byte to end `pending_unlock`. Changing the string requires a
  coordinated Kit+miner review (Kit pins the same literal).
- `sessions-v1` report: schema marker, base-unit integer strings, no
  floats, no secrets; confirmed vs pending vs RPC-reported vs
  unavailable distinguished, never invented; `inj_spent_incl_gas_wei`
  is authorized exposure (deprecated alias `inj_authorized_*` preferred),
  settled spend stays null in this slice.

## 4. Release-workflow requirements (all mandatory)

- Tag `v{version}` on the exact cut commit; release created
  **immutable** (`isImmutable: true` — locks tag plus assets; body text
  stays editable and is never authorization).
- GitHub build provenance for EVERY asset (`gh attestation verify`,
  pinned workflow path + OIDC issuer + `--deny-self-hosted-runners`,
  `gh >= 2.97.0`); release attestation via `gh release verify` /
  `verify-asset` (API-only, immutable releases only).
- `SHA256SUMS` verified THROUGH attestation first, then `sha256sum -c`.
- Asset layout (exact names; renames/repacks fail closed downstream —
  the Kit matches `astatine-{tag}-{os}-{arch}.tar.gz` exactly, where the
  arch label is the per-OS release convention, NOT the Rust target triple):
  `astatine-{tag}-linux-x86_64.tar.gz`,
  `astatine-{tag}-macos-arm64.tar.gz` (Rust `aarch64` maps to release
  label `arm64`),
  `astatine-{tag}-windows-x86_64.zip` (refused by Kit install until a
  RustSec-clean ZIP path exists), plus `SHA256SUMS` and provenance
  bundles. Each archive contains exactly one top-level `astatine`
  executable member (the Kit apply path requires exactly one match).
- Pinned numeric repository id `1454137135` read back from the API at
  cut time (detects rename/reuse); pinned signer workflow identity.

## 5. Maintainer procedure (exact commands + gates)

Run from a clean checkout of the cut commit. Abort (no publish) on ANY
non-zero gate.

```sh
# 0. Clean tree gate.
git status --porcelain | grep . && echo "DIRTY TREE: ABORT" && exit 1

# 1. Locked builds + full checks (both targets where applicable).
cargo fmt --all -- --check
cargo clippy --locked --all-targets --offline -- -D warnings
cargo build --locked --offline
cargo test --locked --offline --bins
cargo test --locked --offline --test capabilities_cli --test status_cli
# Bounded slice (21+ tests incl. the unlock-marker pin test):
cargo test --locked --offline --bins bounded

# 2. Tag (annotated) on the exact commit; push tag only.
git tag -a vX.Y.Z-testnet.N -m "astatine vX.Y.Z-testnet.N"
git push origin vX.Y.Z-testnet.N

# 3. Build release assets per target (pinned toolchain, locked deps),
#    then create the release as immutable with notes (notes are NOT
#    authorization; record tag/commit/digests/workflow identity there).
gh release create vX.Y.Z-testnet.N --prerelease --generate-notes \
  dist/astatine-*.tar.gz dist/astatine-*.zip SHA256SUMS

# 4. Attest every asset (build provenance with pinned identity), then
# verify everything back. Any-workflow attestation must fail: the exact
# signer workflow plus source ref/digest pins are mandatory, matching the
# Kit's verify-then-install gates.
gh attestation verify dist/astatine-<t>.tar.gz -R Jecta-ai/astatine-miner \
  --signer-workflow Jecta-ai/astatine-miner/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z-testnet.N \
  --source-digest <exact-release-commit> \
  --cert-oidc-issuer https://token.actions.githubusercontent.com \
  --deny-self-hosted-runners
gh release verify vX.Y.Z-testnet.N
gh release verify-asset vX.Y.Z-testnet.N dist/astatine-<t>.tar.gz
# SHA256SUMS only after attestation verifies, then:
sha256sum -c SHA256SUMS

# 5. Read back and record: release id, isImmutable=true, commit,
#    per-asset sizes+digests, provenance OIDC identity. Any mismatch
#    aborts the release (delete the tag/release, do not ship).
gh api repos/Jecta-ai/astatine-miner/releases/tags/vX.Y.Z-testnet.N \
  --jq '{id, tag: .tag_name, immutable: .immutable, commit: .target_commitish}'
```

Post-publish, amend this file with the recorded identity (tag, commit,
release id, asset sizes/digests) and the `gh release verify` PASSED
line — the same evidence shape as the `.9` owner affirmation — before
any Kit compatibility entry references the new version.
