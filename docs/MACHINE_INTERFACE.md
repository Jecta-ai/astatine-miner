# Astatine machine interface v1 (Kit ↔ miner contract)

This document is the normative reference for the machine interface the
Kit speaks. `MACHINE_INTERFACE_VERSION = 1` (Kit `policy.rs`) and
`astatine-capabilities-v1` / `schema_version == 1` (miner
`capabilities --json`) are the only reviewed combination. A future
interface version needs its own review on both sides before any release
advertises it; unknown schema versions fail closed even when their shape
looks additive. Capability reports and version banners are compatibility
hints, never authentication and never release provenance.

## 1. `capabilities --json` contract

- Top-level: `{"schema": "astatine-capabilities-v1", "schema_version": 1,
  "miner_version": "<banner>", "operations": [...], "boundaries": [...]}`.
  `miner_version` is an untrusted self-report (never identity).
- Valid additive unknown fields are tolerated per the report's own
  `unknown_fields: ignore` contract. Unknown schemas, versions, or
  access claims fail closed.
- Operation descriptor (reviewed fields): `id`, `availability`
  (`available` | `operator_only` | `unavailable`), `access` object with
  `spending` (bool), `interactive` (`"required"` | other),
  `wallet_unlock`, `spending_confirmation`, `authorization`,
  `network`, `network_scope`, `networks` (array of strings, e.g.
  `["testnet"]`; absence vetoes bounded runs — the Kit checks the
  operator-asserted network is listed, data-driven with no hardcoded
  names), `wallet`, `local_state`,
  `explicit_output_file` (bool), `future_authority` (bool).
- Boundary descriptor: `id` plus an availability claim; any boundary
  that contradicts install/update unavailability fails closed.

## 2. `bounded_run` operation (required for bounded paid runs)

Advertisement (all REQUIRED; absent/unparseable/probe-failed vetoes —
advertisement-required, never banner inference):

```json
{
  "id": "bounded_run",
  "availability": "operator_only",
  "access": {
    "spending": true,
    "interactive": "required",
    "wallet_unlock": "controlling_terminal_when_signing",
    "spending_confirmation": "conditional",
    "authorization": "persisted_policy_or_interactive_confirmation",
    "network": "rpc",
    "network_scope": "verified_testnet_mining_deployment",
    "networks": ["testnet"],
    "wallet": "public_address",
    "local_state": "read_write",
    "explicit_output_file": true,
    "future_authority": false
  }
}
```

CLI surface implied by the advertisement (all enforced by the miner):

- `--max-duration-secs 60..=86400` (wall-clock cap).
- `--max-spend-inj <decimal>` (required, non-zero, floored to cents,
  `<=` configured per-run ceiling; `approved = min(max-spend, ceiling)`).
- `--output-json <path>` (sessions-v1 report destination; Kit supplies a
  Kit-controlled session path, never operator-chosen in managed use).
- `compute_only` + any bounded flag is rejected (no silent downgrade to
  transaction mode, no silent spend).

## 3. `sessions-v1` report (miner → Kit, authoritative actuals)

- Envelope: `{"schema": "astatine-sessions-v1", "schema_version": 1,
  "ok": bool, "stop_reason": str, "termination": str,
  "started_epoch_secs": u64, "ended_epoch_secs": u64,
  "duration_secs_requested": u64|null, "elapsed_secs": u64, ...}`.
- Base units as integer strings (`inj_spent_incl_gas_wei`,
  `remaining_allowance_wei`, `unresolved_exposure_wei`); no floats;
  no raw secrets, ever.
- `inj_spent_incl_gas_wei` is maximum possible INJ authorization
  (authorized exposure, including gas) — NOT settled spend. Settled
  spend is unavailable in this slice. RPC-reported balances are
  unauthenticated and never settlement proof.
- Confirmed vs pending rewards vs RPC-reported vs unavailable are
  distinguished and never conflated; unavailable stays null with a
  reason. `errors: [...]` (string codes) plus `recovery` guidance.
- `ok: false` on any finalize failure, with `finalize_failed: ...` in
  errors; the report never claims `finalized` when finalization errored.
  Write failures are checked and surface as nonzero exits, never silent.

## 4. Wallet-unlock-complete marker

- After a successful interactive wallet unlock in a bounded run, the
  miner prints exactly `ASTATINE_WALLET_UNLOCK_COMPLETE` as one line to
  stderr. Fixed public string: no secrets, amounts, addresses, or
  signatures. The Kit daemon holds the miner PTY and matches this line
  byte-for-byte to end `pending_unlock` (marker is scanned then
  discarded — never persisted, never logged, never proof of anything
  beyond the miner's own claim).
- The exact string is part of the machine interface: changing it requires
  a coordinated Kit+miner review because the daemon matches it
  byte-for-byte (Kit pins the identical literal).

## 5. Version and identity rules

- Tags are exactly `v{version}` with canonical SemVer versions; commits
  are exactly 40 lowercase hex. `tag != v{version}` fails closed.
- The `.9` banner (`0.1.0-testnet.9`) is history, not identity: two
  binaries can share a banner while differing in interface (published
  `.9` predates `bounded_run` and shares only the banner). Builders MUST
  be distinguished by advertisement, never by banner.
- No `testnet.N` naming dependence in negotiation: versions are opaque
  canonical SemVer strings; Mainnet-capable future miners are admitted
  by the same rules (operator assertion + advertisement) with no Kit
  source change.
