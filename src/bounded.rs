//! Bounded paid-run support for the canonical miner (`mine --max-duration-secs / --max-spend-inj / --output-json`).
//!
//! Minimal, canonical-miner-only slice: no second wallet/signer/engine, no
//! PoW/contracts/tokenomics changes, no password transport. Wallet unlock
//! stays interactive through the existing `unlock_selected_interactive`
//! path; bounded runs reuse the miner's authoritative wallet, transaction,
//! journal, and per-session spending mechanisms.
//!
//! A bounded run is `Some` only when at least one of the three new flags is
//! present. Validation keeps the existing device/threads/nodes/compute_only
//! checks and rejects `compute_only` + paid combos as today (runtime bail,
//! not a new clap conflict, so direct API callers are covered too).
//! The per-run branch additionally requires `per_run_sessions_enabled` plus
//! a policy match (checked by the caller via the existing
//! `per_run_policy_matches` gate) plus `max-spend <= ceiling`; the approved
//! limit is `min(max-spend, ceiling)` floored to cents via the existing
//! helpers. Enforcement reuses `RunSessionBudget`,
//! `validate`/`authorize_exposure`, `ShutdownRequest`, `race_with_shutdown`,
//! and `finalize`; the structured `sessions-v1` JSON report reuses
//! `status_json` patterns (schema/version, base units, explicit
//! confirmed-vs-pending-vs-RPC-reported-vs-unavailable, no invented figures).

use crate::config::parse_inj_wei;
use alloy_primitives::U256;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

/// Wall-clock duration bounds for a bounded run (seconds).
pub(crate) const MIN_BOUNDED_DURATION_SECS: u64 = 60;
/// Maximum bounded-run wall-clock lifetime (24 h, matches Kit policy).
pub(crate) const MAX_BOUNDED_DURATION_SECS: u64 = 24 * 3600;

/// Structured sessions-v1 schema marker (reuses `status_json` conventions:
/// explicit schema/version, base units, no floats, no raw secrets).
pub(crate) const SESSIONS_SCHEMA: &str = "astatine-sessions-v1";
pub(crate) const SESSIONS_SCHEMA_VERSION: u32 = 1;

/// Fixed public wallet-unlock-complete marker line: the miner prints exactly
/// this line to stderr after a successful interactive wallet unlock in a
/// bounded run. The Kit's managed paid daemon holds the miner PTY and watches
/// for this line to end `pending_unlock` (the line is never persisted, never
/// logged, and never proof of anything beyond the miner's own claim; it
/// carries no secrets, amounts, addresses, or signatures). The value is part
/// of the Kit↔miner machine interface: changing it requires a coordinated
/// Kit+miner review because the daemon matches it byte-for-byte.
pub(crate) const WALLET_UNLOCK_COMPLETE_MARKER: &str = "ASTATINE_WALLET_UNLOCK_COMPLETE";

/// Validated bounded-run request. Constructed only via
/// [`BoundedRun::from_args`]; `None` means the legacy unbounded path.
#[derive(Debug, Clone)]
pub(crate) struct BoundedRun {
    /// Wall-clock cap in seconds, if requested.
    pub max_duration_secs: Option<u64>,
    /// Requested maximum total INJ exposure, floored to cents.
    pub max_spend_wei: U256,
    /// Canonical requested cap text (for reports).
    pub max_spend_text: String,
    /// Optional structured-report destination (Kit-controlled session dir
    /// in managed use; any operator path in direct CLI use).
    pub output_json: Option<PathBuf>,
}

fn floor_inj_to_cents(value: U256) -> U256 {
    let wei_per_cent = U256::from(10_000_000_000_000_000_u128);
    (value / wei_per_cent) * wei_per_cent
}

impl BoundedRun {
    /// Whether any bounded flag is present on the CLI args.
    pub(crate) fn is_requested(
        max_duration_secs: Option<u64>,
        max_spend_inj: Option<&str>,
        output_json: Option<&Path>,
    ) -> bool {
        max_duration_secs.is_some() || max_spend_inj.is_some() || output_json.is_some()
    }

    /// Validate a bounded request against the configured per-run ceiling.
    ///
    /// Returns `None` for the legacy unbounded path (no bounded flags).
    /// Otherwise requires Testnet Per-run mode (checked by the caller via
    /// `per_run_sessions_enabled` + policy match) and enforces:
    /// - `compute_only` + any bounded flag is rejected;
    /// - duration, when present, is 60..=86400;
    /// - `max-spend` is required, parses via `parse_inj_wei`, is non-zero,
    ///   and does not exceed `configured_ceiling`;
    /// - approved spend is `min(max-spend, ceiling)` floored to cents.
    pub(crate) fn from_args(
        compute_only: bool,
        max_duration_secs: Option<u64>,
        max_spend_inj: Option<&str>,
        output_json: Option<PathBuf>,
        configured_ceiling: U256,
        per_run_enabled: bool,
    ) -> Result<Option<Self>> {
        if !Self::is_requested(max_duration_secs, max_spend_inj, output_json.as_deref()) {
            return Ok(None);
        }
        if compute_only {
            bail!(
                "bounded paid options require transaction mode; --compute-only never signs or spends"
            );
        }
        if !per_run_enabled {
            bail!(
                "bounded runs require per-run spending sessions; run `astatine init --per-run-sessions` to migrate explicitly"
            );
        }
        if let Some(duration) = max_duration_secs
            && !(MIN_BOUNDED_DURATION_SECS..=MAX_BOUNDED_DURATION_SECS).contains(&duration)
        {
            bail!("--max-duration-secs must be 60..=86400 seconds");
        }
        let max_spend_text = max_spend_inj
            .context("bounded runs require --max-spend-inj (maximum total INJ exposure)")?;
        let max_spend_text = max_spend_text.trim().to_owned();
        if max_spend_text.is_empty() {
            bail!("--max-spend-inj must be a decimal INJ amount with at most 18 decimals");
        }
        let requested = parse_inj_wei(&max_spend_text)
            .context("--max-spend-inj must be a decimal INJ amount with at most 18 decimals")?;
        if requested.is_zero() {
            bail!("--max-spend-inj must be positive");
        }
        if requested > configured_ceiling {
            bail!(
                "requested --max-spend-inj exceeds the configured per-run ceiling; lower the request or raise the ceiling via `astatine init`"
            );
        }
        let approved = floor_inj_to_cents(requested.min(configured_ceiling));
        if approved.is_zero() {
            bail!("bounded spend floors to zero cents; raise --max-spend-inj");
        }
        Ok(Some(Self {
            max_duration_secs,
            max_spend_wei: approved,
            max_spend_text,
            output_json,
        }))
    }

    /// Approved spend for `RunSessionBudget` (already floored).
    pub(crate) fn approved_limit(&self) -> U256 {
        self.max_spend_wei
    }
}

/// Minimal sessions-v1 JSON report writer. Reuses `status_json` patterns:
/// schema/version, integer base units as strings, explicit
/// confirmed-vs-pending-vs-RPC-reported-vs-unavailable, no floats, no raw
/// secrets, no invented figures (unavailable stays null with a reason).
pub(crate) fn write_sessions_report(
    output_json: Option<&Path>,
    report: &serde_json::Value,
) -> Result<()> {
    let Some(path) = output_json else {
        return Ok(());
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        bail!("--output-json parent directory does not exist");
    }
    let text = serde_json::to_string_pretty(report).context("serialize sessions-v1 report")?;
    std::fs::write(path, format!("{text}\n"))
        .with_context(|| format!("write sessions-v1 report to {}", path.to_string_lossy()))?;
    Ok(())
}

/// Build the sessions-v1 report value. All financial/observational figures
/// that cannot be established from the miner's authoritative state stay
/// null with an explicit reason; confirmed vs pending vs RPC-reported vs
/// unavailable are distinguished and never conflated.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sessions_v1_report(
    ok: bool,
    stop_reason: &str,
    termination: &str,
    started_epoch_secs: u64,
    ended_epoch_secs: u64,
    duration_secs_requested: Option<u64>,
    elapsed_secs: u64,
    nodes: &[u8],
    device: &str,
    threads: Option<usize>,
    avg_hashrate_hs: Option<u64>,
    peak_hashrate_hs: Option<u64>,
    hashrate_note: &str,
    proofs: Option<serde_json::Value>,
    windows: Option<serde_json::Value>,
    confirmed_rewards: Option<serde_json::Value>,
    pending_rewards: Option<serde_json::Value>,
    inj_spent_incl_gas_wei: Option<U256>,
    remaining_allowance_wei: Option<U256>,
    unresolved_exposure_wei: Option<U256>,
    errors: &[String],
    recovery: &str,
) -> serde_json::Value {
    serde_json::json!({
        "schema": SESSIONS_SCHEMA,
        "schema_version": SESSIONS_SCHEMA_VERSION,
        "ok": ok,
        "stop_reason": stop_reason,
        "termination": termination,
        "started_epoch_secs": started_epoch_secs,
        "ended_epoch_secs": ended_epoch_secs,
        "duration_secs_requested": duration_secs_requested,
        "elapsed_secs": elapsed_secs,
        "nodes": nodes,
        "hardware": {"device": device, "threads": threads},
        "avg_hashrate_hs": avg_hashrate_hs,
        "peak_hashrate_hs": peak_hashrate_hs,
        "hashrate_note": hashrate_note,
        "proofs": proofs,
        "windows": windows,
        "confirmed_rewards": confirmed_rewards,
        "pending_rewards": pending_rewards,
        "rewards_note": "confirmed vs pending vs RPC-reported are distinguished; RPC-reported balances are unauthenticated and never settlement proof; unavailable stays null",
        "inj_spent_incl_gas_wei": inj_spent_incl_gas_wei.map(|v| v.to_string()),
        "inj_spent_note": "DEPRECATED alias for inj_authorized: maximum possible INJ authorization consumed, including gas (authorized exposure, not settled spend); use inj_authorized_incl_gas_wei; RPC receipts never refund signing authority; unavailable stays null",
        "inj_authorized_incl_gas_wei": inj_spent_incl_gas_wei.map(|v| v.to_string()),
        "inj_authorized_note": "Maximum possible INJ authorization (authorized exposure), including gas, from the miner's authoritative journal/report when present; not settled spend (settled spend unavailable in this slice)",
        "inj_settled_incl_gas_wei": None::<String>,
        "inj_settled_note": "Settled on-chain spend is unavailable in this slice; only authorized exposure is reported, never conflated with settled",
        "rpc_reported_rewards": None::<String>,
        "rpc_reported_note": "RPC-reported balances are unauthenticated and never settlement proof; unavailable stays null, never conflated with confirmed/pending",
        "remaining_allowance_wei": remaining_allowance_wei.map(|v| v.to_string()),
        "unresolved_exposure_wei": unresolved_exposure_wei.map(|v| v.to_string()),
        "errors": errors,
        "recovery": recovery,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlock_complete_marker_is_pinned_for_kit_interop() {
        // The Kit daemon matches this byte-for-byte to end pending_unlock;
        // any change needs a coordinated Kit+miner review.
        assert_eq!(
            WALLET_UNLOCK_COMPLETE_MARKER,
            "ASTATINE_WALLET_UNLOCK_COMPLETE"
        );
    }

    fn ceiling_inj(whole: u64) -> U256 {
        U256::from(whole) * U256::from(1_000_000_000_000_000_000_u128)
    }

    #[test]
    fn unbounded_when_no_flags() {
        let run = BoundedRun::from_args(false, None, None, None, ceiling_inj(1), true)
            .expect("unbounded parses");
        assert!(run.is_none());
    }

    #[test]
    fn bounded_requires_spend_and_enforces_ceiling() {
        // Missing spend with duration present fails.
        assert!(BoundedRun::from_args(false, Some(300), None, None, ceiling_inj(1), true).is_err());
        // Spend above ceiling fails.
        assert!(
            BoundedRun::from_args(false, Some(300), Some("2"), None, ceiling_inj(1), true).is_err()
        );
        // Zero spend fails.
        assert!(
            BoundedRun::from_args(false, Some(300), Some("0"), None, ceiling_inj(1), true).is_err()
        );
        // Valid bounded run approves min(spend, ceiling) floored.
        let run = BoundedRun::from_args(false, Some(300), Some("0.5"), None, ceiling_inj(1), true)
            .expect("valid bounded")
            .expect("bounded");
        assert_eq!(run.max_duration_secs, Some(300));
        assert!(!run.max_spend_wei.is_zero());
        assert!(run.max_spend_wei <= ceiling_inj(1));
        // Cross-layer floor-compatibility with the Kit (minimum 0.01 INJ =
        // one cent): 0.003 INJ would floor to zero cents here and is rejected
        // there as `BadMaxInj`; both layers reject sub-cent max-spend.
        assert!(
            BoundedRun::from_args(false, Some(300), Some("0.003"), None, ceiling_inj(1), true)
                .is_err(),
            "sub-cent max-spend must fail (floors to zero)"
        );
        assert!(
            BoundedRun::from_args(false, Some(300), Some("0.01"), None, ceiling_inj(1), true)
                .is_ok(),
            "one-cent minimum must pass"
        );
    }

    #[test]
    fn compute_only_plus_bounded_is_rejected() {
        assert!(
            BoundedRun::from_args(true, Some(300), Some("0.5"), None, ceiling_inj(1), true)
                .is_err()
        );
        assert!(
            BoundedRun::from_args(
                true,
                None,
                None,
                Some(PathBuf::from("/tmp/out.json")),
                ceiling_inj(1),
                true
            )
            .is_err()
        );
    }

    #[test]
    fn per_run_mode_is_required() {
        assert!(
            BoundedRun::from_args(false, Some(300), Some("0.5"), None, ceiling_inj(1), false)
                .is_err()
        );
    }

    #[test]
    fn duration_bounds_are_enforced() {
        assert!(
            BoundedRun::from_args(false, Some(59), Some("0.5"), None, ceiling_inj(1), true)
                .is_err()
        );
        assert!(
            BoundedRun::from_args(false, Some(86401), Some("0.5"), None, ceiling_inj(1), true)
                .is_err()
        );
    }

    #[test]
    fn sessions_report_has_no_floats_and_distinguishes_sources() {
        let report = sessions_v1_report(
            true,
            "expired",
            "wall-clock bound reached; no signal beyond the owned child/group",
            1,
            301,
            Some(300),
            300,
            &[1, 3],
            "cpu",
            Some(4),
            Some(170_000),
            None,
            "untrusted miner stdout progress hint; possibly stale; never settlement proof",
            None,
            None,
            None,
            None,
            Some(U256::from(3_000_000_000_000_000_u128)),
            Some(U256::from(500_000_000_000_000_000_u128)),
            None,
            &[],
            "none_required",
        );
        assert_eq!(report["schema"], SESSIONS_SCHEMA);
        assert_eq!(report["schema_version"], SESSIONS_SCHEMA_VERSION);
        // No floats anywhere.
        fn no_floats(v: &serde_json::Value) {
            match v {
                serde_json::Value::Number(n) => assert!(!n.is_f64(), "float in report"),
                serde_json::Value::Array(items) => items.iter().for_each(no_floats),
                serde_json::Value::Object(map) => map.values().for_each(no_floats),
                _ => {}
            }
        }
        no_floats(&report);
        assert!(
            report["rewards_note"]
                .as_str()
                .unwrap()
                .contains("confirmed vs pending")
        );
    }
}
