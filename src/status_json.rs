use crate::{
    cli::Network,
    config::{ConfigProvenance, ConfigStore},
    deployment::DeploymentManifest,
    rpc::{
        CandidateInfo, DeploymentVerification, NetworkClient, NodeState, NodeView, ReadSnapshot,
        WorkInfo,
    },
};
use alloy_primitives::{Address, U256};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::{
    io::{self, Write},
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const SCHEMA: &str = "astatine-status-v1";
pub(crate) const SCHEMA_VERSION: u32 = 1;
const TIME_UNIT: &str = "seconds_since_unix_epoch_utc";

#[derive(Serialize)]
struct StatusReport {
    schema: &'static str,
    schema_version: u32,
    miner_version: &'static str,
    binary: &'static str,
    ok: bool,
    attempt_started_at: Option<TimePoint>,
    observed_at: Option<TimePoint>,
    error: Option<StatusError>,
    network: NetworkInfo,
    observation: ObservationInfo,
    miner_process: UnknownState,
    wallet: WalletInfo,
    block: Option<BlockInfo>,
    balances: Balances,
    transactions: UnknownState,
    rewards: RewardInfo,
    nodes: Vec<NodeInfo>,
    verification: Option<VerificationInfo>,
}

#[derive(Serialize)]
struct TimePoint {
    unix_seconds: u64,
    unit: &'static str,
}

#[derive(Serialize)]
struct StatusError {
    stage: &'static str,
    code: &'static str,
    message: &'static str,
}

#[derive(Serialize)]
struct NetworkInfo {
    id: Option<&'static str>,
    chain_id: Option<u64>,
    source: &'static str,
}

#[derive(Serialize)]
struct ObservationInfo {
    source: &'static str,
    trust: &'static str,
    finality: &'static str,
    independent_proof: &'static str,
    stale: &'static str,
}

#[derive(Serialize)]
struct UnknownState {
    state: &'static str,
    reason: &'static str,
}

#[derive(Serialize)]
struct RewardInfo {
    state: &'static str,
    reason: &'static str,
    source: &'static str,
}

#[derive(Serialize)]
struct WalletInfo {
    address: Option<String>,
    selection: &'static str,
}

#[derive(Serialize)]
struct BlockInfo {
    number: u64,
    hash: String,
    timestamp: TimePoint,
    age_seconds: Option<u64>,
    source: &'static str,
    finality: &'static str,
    freshness: &'static str,
}

#[derive(Serialize)]
struct Balances {
    native: BalanceInfo,
    ast: BalanceInfo,
}

#[derive(Serialize)]
struct BalanceInfo {
    symbol: Option<String>,
    decimals: Option<u8>,
    base_unit: Option<&'static str>,
    value: Option<String>,
    status: &'static str,
    source: &'static str,
    finality: &'static str,
    error: Option<SafeError>,
}

#[derive(Clone, Copy, Serialize)]
struct SafeError {
    code: &'static str,
    message: &'static str,
}

#[derive(Serialize)]
struct VerificationInfo {
    reference_snapshot: &'static str,
    token: &'static str,
    coordinator: &'static str,
}

#[derive(Serialize)]
struct NodeInfo {
    id: u8,
    address: String,
    pin: PinInfo,
    state: Option<NodeStateInfo>,
    error: Option<SafeError>,
}

#[derive(Serialize)]
struct PinInfo {
    runtime_verified: bool,
    abi_verified: bool,
}

#[derive(Serialize)]
struct NodeStateInfo {
    eligible: bool,
    mining_paused: bool,
    finalizable: bool,
    eligibility_reason: &'static str,
    work: WorkInfoJson,
    candidate: Option<CandidateInfoJson>,
}

#[derive(Serialize)]
struct WorkInfoJson {
    started: bool,
    ended: bool,
    window_id: u64,
    window_start: TimePoint,
    window_expiry: TimePoint,
    seed: String,
    prev_hash: String,
    target: String,
}

#[derive(Serialize)]
struct CandidateInfoJson {
    miner: String,
    nonce: String,
    work_hash: String,
    submitted_at: TimePoint,
    first_valid_solve_seconds: u64,
}

#[derive(Clone, Copy)]
enum WalletSelection {
    Unknown,
    NotSelected,
    Selected(Address),
}

#[derive(Clone, Copy)]
enum NetworkSource {
    DefaultConfiguration,
    LocalConfiguration,
    Unavailable,
}

impl NetworkSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::DefaultConfiguration => "default_configuration",
            Self::LocalConfiguration => "local_configuration",
            Self::Unavailable => "unavailable",
        }
    }
}

impl From<ConfigProvenance> for NetworkSource {
    fn from(value: ConfigProvenance) -> Self {
        match value {
            ConfigProvenance::DefaultConfiguration => Self::DefaultConfiguration,
            ConfigProvenance::LocalConfiguration => Self::LocalConfiguration,
        }
    }
}

struct StatusFailure {
    network: Option<Network>,
    chain_id: Option<u64>,
    wallet: WalletSelection,
    network_source: NetworkSource,
    stage: &'static str,
    code: &'static str,
    message: &'static str,
}

pub(crate) async fn run() -> Result<()> {
    let attempt_started_at = unix_seconds();
    match collect_status().await {
        Ok((network, client, wallet, snapshot, network_source)) => {
            let observed_at = unix_seconds();
            write_report(&report_from_snapshot(
                attempt_started_at,
                observed_at,
                network,
                network_source,
                &client.manifest,
                &client.verification,
                wallet,
                &snapshot,
            ))
        }
        Err(failure) => {
            write_report(&failure_report(attempt_started_at, failure))?;
            bail!("status --json failed; structured error was written to stdout")
        }
    }
}

type CollectedStatus = (
    Network,
    NetworkClient,
    Option<Address>,
    ReadSnapshot,
    NetworkSource,
);

async fn collect_status() -> std::result::Result<CollectedStatus, StatusFailure> {
    let store = ConfigStore::system_default().map_err(|_| StatusFailure {
        network: None,
        chain_id: None,
        wallet: WalletSelection::Unknown,
        network_source: NetworkSource::Unavailable,
        stage: "configuration",
        code: "configuration_unavailable",
        message: "local configuration could not be located or read",
    })?;
    let read_only = store.load_read_only().map_err(|_| StatusFailure {
        network: None,
        chain_id: None,
        wallet: WalletSelection::Unknown,
        network_source: NetworkSource::Unavailable,
        stage: "configuration",
        code: "configuration_unavailable",
        message: "local configuration could not be read or validated",
    })?;
    let config = read_only.config;
    let network_source = NetworkSource::from(read_only.provenance);
    let network = config.network;
    let chain_id = DeploymentManifest::load(network)
        .ok()
        .map(|manifest| manifest.chain_id);
    let wallet = match config.wallet_address.as_deref() {
        Some(value) => match Address::from_str(value) {
            Ok(address) => Some(address),
            Err(_) => {
                return Err(StatusFailure {
                    network: Some(network),
                    chain_id,
                    wallet: WalletSelection::Unknown,
                    network_source,
                    stage: "configuration",
                    code: "wallet_address_invalid",
                    message: "configured wallet address is invalid",
                });
            }
        },
        None => None,
    };
    let wallet_selection = wallet
        .map(WalletSelection::Selected)
        .unwrap_or(WalletSelection::NotSelected);
    let client = NetworkClient::connect_with_rpc_captured_diagnostics(
        network,
        config.rpc_override(network),
    )
    .await
    .map_err(|_| StatusFailure {
        network: Some(network),
        chain_id,
        wallet: wallet_selection,
        network_source,
        stage: "rpc",
        code: "selected_rpc_unavailable",
        message: "selected RPC could not be reached or verified against the bundled deployment manifest",
    })?;
    let snapshot = client.snapshot(wallet).await.map_err(|_| StatusFailure {
        network: Some(network),
        chain_id: Some(client.manifest.chain_id),
        wallet: wallet_selection,
        network_source,
        stage: "snapshot",
        code: "status_snapshot_unavailable",
        message: "selected RPC status snapshot could not be read consistently",
    })?;
    Ok((network, client, wallet, snapshot, network_source))
}

#[allow(clippy::too_many_arguments)]
fn report_from_snapshot(
    attempt_started_at: Option<u64>,
    observed_at: Option<u64>,
    network: Network,
    network_source: NetworkSource,
    manifest: &DeploymentManifest,
    verification: &DeploymentVerification,
    wallet: Option<Address>,
    snapshot: &ReadSnapshot,
) -> StatusReport {
    let native = native_balance(manifest, wallet.is_some(), snapshot);
    let ast = ast_balance(manifest, verification, wallet.is_some(), snapshot);
    let nodes = snapshot.nodes.iter().map(node_info).collect();
    StatusReport {
        schema: SCHEMA,
        schema_version: SCHEMA_VERSION,
        miner_version: env!("CARGO_PKG_VERSION"),
        binary: "astatine",
        ok: true,
        attempt_started_at: attempt_started_at.map(time_point),
        observed_at: observed_at.map(time_point),
        error: None,
        network: NetworkInfo {
            id: Some(network_id(network)),
            chain_id: Some(manifest.chain_id),
            source: network_source.as_str(),
        },
        observation: ObservationInfo {
            source: "selected_rpc",
            trust: "unauthenticated",
            finality: "unverified",
            independent_proof: "not_provided",
            stale: "not_assessed",
        },
        miner_process: unknown_state(),
        wallet: wallet_info(wallet),
        block: Some(BlockInfo {
            number: snapshot.block.number,
            hash: format!("{:#x}", snapshot.block.hash),
            timestamp: time_point(snapshot.block.timestamp),
            age_seconds: observed_at.and_then(|observed| {
                (snapshot.block.timestamp > 0)
                    .then(|| observed.checked_sub(snapshot.block.timestamp))
                    .flatten()
            }),
            source: "selected_rpc",
            finality: "unverified",
            freshness: "not_independently_verified",
        }),
        balances: Balances { native, ast },
        transactions: unknown_state(),
        rewards: RewardInfo {
            state: "not_inferred",
            reason: "token_balance_is_not_per_window_reward_attribution",
            source: "none",
        },
        nodes,
        verification: Some(verification_info(manifest, verification)),
    }
}

fn failure_report(attempt_started_at: Option<u64>, failure: StatusFailure) -> StatusReport {
    let unavailable = SafeError {
        code: "status_unavailable",
        message: "no selected RPC status snapshot is available",
    };
    let (wallet_address, wallet_selection) = match failure.wallet {
        WalletSelection::Unknown => (None, "unknown"),
        WalletSelection::NotSelected => (None, "not_selected"),
        WalletSelection::Selected(address) => (Some(format!("{address:#x}")), "selected"),
    };
    StatusReport {
        schema: SCHEMA,
        schema_version: SCHEMA_VERSION,
        miner_version: env!("CARGO_PKG_VERSION"),
        binary: "astatine",
        ok: false,
        attempt_started_at: attempt_started_at.map(time_point),
        observed_at: None,
        error: Some(StatusError {
            stage: failure.stage,
            code: failure.code,
            message: failure.message,
        }),
        network: NetworkInfo {
            id: failure.network.map(network_id),
            chain_id: failure.chain_id,
            source: failure.network_source.as_str(),
        },
        observation: ObservationInfo {
            source: "none",
            trust: "none",
            finality: "not_available",
            independent_proof: "not_provided",
            stale: "not_assessed",
        },
        miner_process: unknown_state(),
        wallet: WalletInfo {
            address: wallet_address,
            selection: wallet_selection,
        },
        block: None,
        balances: Balances {
            native: unavailable_balance(None, None, None, "none", unavailable),
            ast: unavailable_balance(None, None, None, "none", unavailable),
        },
        transactions: unknown_state(),
        rewards: RewardInfo {
            state: "not_inferred",
            reason: "token_balance_is_not_per_window_reward_attribution",
            source: "none",
        },
        nodes: Vec::new(),
        verification: None,
    }
}

fn native_balance(
    manifest: &DeploymentManifest,
    wallet_selected: bool,
    snapshot: &ReadSnapshot,
) -> BalanceInfo {
    if !wallet_selected {
        return not_requested_balance(
            manifest.native_symbol.clone(),
            manifest.native_decimals,
            "wei",
        );
    }
    match snapshot.native_balance {
        Some(value) => observed_balance(
            manifest.native_symbol.clone(),
            manifest.native_decimals,
            "wei",
            value,
        ),
        None => unavailable_balance(
            Some(manifest.native_symbol.clone()),
            Some(manifest.native_decimals),
            Some("wei"),
            "selected_rpc",
            SafeError {
                code: "native_balance_unavailable",
                message: "selected RPC native balance was unavailable or inconsistent",
            },
        ),
    }
}

fn ast_balance(
    manifest: &DeploymentManifest,
    verification: &DeploymentVerification,
    wallet_selected: bool,
    snapshot: &ReadSnapshot,
) -> BalanceInfo {
    let Some(token) = manifest.ast_token.as_ref() else {
        return not_configured_balance();
    };
    if !wallet_selected {
        return not_requested_balance(token.symbol.clone(), token.decimals, "token_base_units");
    }
    if !verification.token_verified {
        return unavailable_balance(
            Some(token.symbol.clone()),
            Some(token.decimals),
            Some("token_base_units"),
            "selected_rpc",
            SafeError {
                code: "ast_token_unverified",
                message: "AST token runtime verification did not complete",
            },
        );
    }
    if let Some(value) = snapshot.ast_balance {
        return observed_balance(
            token.symbol.clone(),
            token.decimals,
            "token_base_units",
            value,
        );
    }
    unavailable_balance(
        Some(token.symbol.clone()),
        Some(token.decimals),
        Some("token_base_units"),
        "selected_rpc",
        SafeError {
            code: "ast_balance_unavailable",
            message: "selected RPC AST balance was unavailable or inconsistent",
        },
    )
}

fn observed_balance(
    symbol: String,
    decimals: u8,
    base_unit: &'static str,
    value: U256,
) -> BalanceInfo {
    BalanceInfo {
        symbol: Some(symbol),
        decimals: Some(decimals),
        base_unit: Some(base_unit),
        value: Some(value.to_string()),
        status: "observed",
        source: "selected_rpc",
        finality: "unverified",
        error: None,
    }
}

fn not_requested_balance(symbol: String, decimals: u8, base_unit: &'static str) -> BalanceInfo {
    BalanceInfo {
        symbol: Some(symbol),
        decimals: Some(decimals),
        base_unit: Some(base_unit),
        value: None,
        status: "not_requested",
        source: "none",
        finality: "not_available",
        error: None,
    }
}

fn not_configured_balance() -> BalanceInfo {
    BalanceInfo {
        symbol: None,
        decimals: None,
        base_unit: None,
        value: None,
        status: "not_configured",
        source: "none",
        finality: "not_available",
        error: None,
    }
}

fn unavailable_balance(
    symbol: Option<String>,
    decimals: Option<u8>,
    base_unit: Option<&'static str>,
    source: &'static str,
    error: SafeError,
) -> BalanceInfo {
    BalanceInfo {
        symbol,
        decimals,
        base_unit,
        value: None,
        status: "unavailable",
        source,
        finality: "not_available",
        error: Some(error),
    }
}

fn wallet_info(wallet: Option<Address>) -> WalletInfo {
    WalletInfo {
        address: wallet.map(|address| format!("{address:#x}")),
        selection: if wallet.is_some() {
            "selected"
        } else {
            "not_selected"
        },
    }
}

fn verification_info(
    manifest: &DeploymentManifest,
    verification: &DeploymentVerification,
) -> VerificationInfo {
    VerificationInfo {
        reference_snapshot: verification_status(
            manifest.reference_snapshot.is_some(),
            verification.reference_snapshot_verified,
        ),
        token: verification_status(manifest.ast_token.is_some(), verification.token_verified),
        coordinator: verification_status(
            manifest.genesis_coordinator.is_some(),
            verification.coordinator.abi_verified,
        ),
    }
}

fn verification_status(configured: bool, verified: bool) -> &'static str {
    if !configured {
        "not_configured"
    } else if verified {
        "verified"
    } else {
        "unverified"
    }
}

fn node_info(node: &NodeView) -> NodeInfo {
    NodeInfo {
        id: node.id,
        address: format!("{:#x}", node.address),
        pin: PinInfo {
            runtime_verified: node.pin.runtime_verified,
            abi_verified: node.pin.abi_verified,
        },
        state: node.state.as_ref().map(node_state_info),
        error: node.state.is_none().then_some(SafeError {
            code: "node_state_unavailable",
            message: "node state was not available from the selected RPC",
        }),
    }
}

fn node_state_info(state: &NodeState) -> NodeStateInfo {
    NodeStateInfo {
        eligible: state.eligible,
        mining_paused: state.mining_paused,
        finalizable: state.finalizable,
        eligibility_reason: state.eligibility_reason,
        work: work_info_json(&state.work),
        candidate: state.candidate.as_ref().map(candidate_info_json),
    }
}

fn work_info_json(work: &WorkInfo) -> WorkInfoJson {
    WorkInfoJson {
        started: work.started,
        ended: work.ended,
        window_id: work.window_id,
        window_start: time_point(work.window_start_time),
        window_expiry: time_point(work.window_expiry_time),
        seed: format!("{:#x}", work.seed),
        prev_hash: format!("{:#x}", work.prev_hash),
        target: format!("{:#x}", work.target),
    }
}

fn candidate_info_json(candidate: &CandidateInfo) -> CandidateInfoJson {
    CandidateInfoJson {
        miner: format!("{:#x}", candidate.miner),
        nonce: candidate.nonce.to_string(),
        work_hash: format!("{:#x}", candidate.work_hash),
        submitted_at: time_point(candidate.submitted_at),
        first_valid_solve_seconds: candidate.first_valid_solve_secs,
    }
}

fn unknown_state() -> UnknownState {
    UnknownState {
        state: "unknown",
        reason: "not_provided_by_one_shot_status",
    }
}

fn time_point(unix_seconds: u64) -> TimePoint {
    TimePoint {
        unix_seconds,
        unit: TIME_UNIT,
    }
}

fn network_id(network: Network) -> &'static str {
    match network {
        Network::Testnet => "testnet",
        Network::Mainnet => "mainnet",
    }
}

fn unix_seconds() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
}

fn write_report(report: &StatusReport) -> Result<()> {
    let serialized = serde_json::to_vec_pretty(report).context("serialize status JSON report")?;
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&serialized)
        .context("write status JSON report")?;
    stdout
        .write_all(b"\n")
        .context("write status JSON report")?;
    stdout.flush().context("flush status JSON report")
}

#[cfg(test)]
mod tests {
    use super::{
        NetworkSource, SCHEMA, SCHEMA_VERSION, StatusFailure, TIME_UNIT, WalletSelection,
        failure_report, report_from_snapshot,
    };
    use crate::{
        cli::Network,
        deployment::DeploymentManifest,
        rpc::{
            BlockSnapshot, CandidateInfo, ContractPinStatus, DeploymentVerification, NodeState,
            NodeView, ReadSnapshot, WorkInfo,
        },
    };
    use alloy_primitives::{Address, B256, Bytes, U256};
    use serde_json::Value;
    use std::collections::HashMap;

    fn fake_manifest() -> DeploymentManifest {
        DeploymentManifest::load(Network::Testnet).expect("testnet manifest should load")
    }

    fn fake_verification() -> DeploymentVerification {
        DeploymentVerification {
            token_verified: true,
            coordinator: ContractPinStatus {
                runtime_verified: true,
                abi_verified: true,
                error: None,
            },
            reference_snapshot_verified: true,
            nodes: HashMap::new(),
        }
    }

    fn fake_snapshot() -> ReadSnapshot {
        ReadSnapshot {
            block: BlockSnapshot {
                number: 42,
                timestamp: 1_700_000_000,
                hash: B256::with_last_byte(0x42),
            },
            native_balance: Some(U256::from(1_234_u64)),
            native_balance_error: None,
            ast_balance: Some(U256::from(5_678_u64)),
            ast_balance_error: None,
            nodes: vec![NodeView {
                id: 1,
                address: Address::with_last_byte(0x11),
                pin: ContractPinStatus {
                    runtime_verified: true,
                    abi_verified: true,
                    error: None,
                },
                state: Some(NodeState {
                    work: WorkInfo {
                        started: true,
                        ended: false,
                        window_id: 7,
                        window_start_time: 1_699_999_900,
                        window_expiry_time: 1_700_000_100,
                        seed: B256::with_last_byte(0x21),
                        prev_hash: B256::with_last_byte(0x22),
                        target: U256::from(99_u64),
                        reward_per_window: U256::from(100_u64),
                        remaining_allocation: U256::from(200_u64),
                        max_header_length: 64,
                        submission_fee: U256::from(3_u64),
                    },
                    candidate: Some(CandidateInfo {
                        miner: Address::with_last_byte(0x31),
                        nonce: 123,
                        work_hash: B256::with_last_byte(0x32),
                        submitted_at: 1_700_000_050,
                        header: Bytes::new(),
                        first_valid_solve_secs: 5,
                    }),
                    mining_paused: false,
                    eligible: true,
                    finalizable: false,
                    eligibility_reason: "eligible",
                }),
                error: None,
            }],
        }
    }

    fn report_json_with_source(
        snapshot: &ReadSnapshot,
        wallet: Option<Address>,
        verification: &DeploymentVerification,
        source: NetworkSource,
    ) -> Value {
        let manifest = fake_manifest();
        serde_json::to_value(report_from_snapshot(
            Some(1_700_000_100),
            Some(1_700_000_123),
            Network::Testnet,
            source,
            &manifest,
            verification,
            wallet,
            snapshot,
        ))
        .expect("status report should serialize")
    }

    fn report_json_with_verification(
        snapshot: &ReadSnapshot,
        wallet: Option<Address>,
        verification: &DeploymentVerification,
    ) -> Value {
        report_json_with_source(
            snapshot,
            wallet,
            verification,
            NetworkSource::LocalConfiguration,
        )
    }

    fn report_json(snapshot: &ReadSnapshot, wallet: Option<Address>) -> Value {
        let verification = fake_verification();
        report_json_with_verification(snapshot, wallet, &verification)
    }

    #[test]
    fn base_units_timestamp_and_unknown_states_are_explicit() {
        let report = report_json(&fake_snapshot(), Some(Address::with_last_byte(0x41)));
        assert_eq!(report["schema"], SCHEMA);
        assert_eq!(report["schema_version"], SCHEMA_VERSION);
        assert_eq!(report["miner_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(report["ok"], true);
        assert_eq!(
            report["attempt_started_at"]["unix_seconds"],
            1_700_000_100_u64
        );
        assert_eq!(report["observed_at"]["unix_seconds"], 1_700_000_123_u64);
        assert_eq!(report["observed_at"]["unit"], TIME_UNIT);
        assert_eq!(report["block"]["age_seconds"], 123);
        assert_eq!(report["network"]["id"], "testnet");
        assert_eq!(report["network"]["chain_id"], 1439);
        assert_eq!(report["observation"]["source"], "selected_rpc");
        assert_eq!(report["observation"]["finality"], "unverified");
        assert_eq!(report["observation"]["independent_proof"], "not_provided");
        assert_eq!(report["miner_process"]["state"], "unknown");
        assert_eq!(report["transactions"]["state"], "unknown");
        assert_eq!(report["rewards"]["state"], "not_inferred");
        assert_eq!(report["block"]["timestamp"]["unit"], TIME_UNIT);
        assert_eq!(report["balances"]["native"]["value"], "1234");
        assert_eq!(report["balances"]["native"]["decimals"], 18);
        assert_eq!(report["balances"]["native"]["base_unit"], "wei");
        assert_eq!(report["balances"]["ast"]["value"], "5678");
        assert_eq!(report["balances"]["ast"]["decimals"], 9);
        assert_eq!(report["balances"]["ast"]["base_unit"], "token_base_units");
        assert_eq!(report["nodes"][0]["state"]["work"]["target"], "0x63");
        assert_eq!(report["nodes"][0]["state"]["candidate"]["nonce"], "123");
    }

    #[test]
    fn unavailable_balances_and_node_errors_do_not_expose_raw_error_text() {
        let mut snapshot = fake_snapshot();
        snapshot.native_balance = None;
        snapshot.native_balance_error =
            Some("SENTINEL_NATIVE https://user:password@example.invalid".to_owned());
        snapshot.ast_balance = None;
        snapshot.ast_balance_error = Some("SENTINEL_AST /dev/tty secret".to_owned());
        snapshot.nodes[0].state = None;
        snapshot.nodes[0].error = Some("SENTINEL_NODE raw provider chain".to_owned());
        let report = report_json(&snapshot, Some(Address::with_last_byte(0x41)));
        let text = serde_json::to_string(&report).expect("report should serialize");
        assert!(!text.contains("SENTINEL"));
        assert!(!text.contains("example.invalid"));
        assert_eq!(report["balances"]["native"]["value"], Value::Null);
        assert_eq!(report["balances"]["native"]["status"], "unavailable");
        assert_eq!(
            report["balances"]["native"]["error"]["code"],
            "native_balance_unavailable"
        );
        assert_eq!(report["balances"]["ast"]["status"], "unavailable");
        assert_eq!(report["nodes"][0]["state"], Value::Null);
        assert_eq!(
            report["nodes"][0]["error"]["code"],
            "node_state_unavailable"
        );
    }

    #[test]
    fn absent_wallet_marks_balances_not_requested() {
        let mut snapshot = fake_snapshot();
        snapshot.native_balance = None;
        snapshot.ast_balance = None;
        let report = report_json(&snapshot, None);
        assert_eq!(report["wallet"]["selection"], "not_selected");
        assert_eq!(report["balances"]["native"]["status"], "not_requested");
        assert_eq!(report["balances"]["ast"]["status"], "not_requested");
        assert_eq!(report["balances"]["native"]["value"], Value::Null);
    }

    #[test]
    fn network_source_distinguishes_defaults_local_and_unavailable() {
        let verification = fake_verification();
        let default_report = report_json_with_source(
            &fake_snapshot(),
            Some(Address::with_last_byte(0x41)),
            &verification,
            NetworkSource::DefaultConfiguration,
        );
        assert_eq!(default_report["network"]["source"], "default_configuration");

        let local_report = report_json_with_source(
            &fake_snapshot(),
            Some(Address::with_last_byte(0x41)),
            &verification,
            NetworkSource::LocalConfiguration,
        );
        assert_eq!(local_report["network"]["source"], "local_configuration");

        let default_failure = failure_report(
            Some(123),
            StatusFailure {
                network: Some(Network::Testnet),
                chain_id: Some(1439),
                wallet: WalletSelection::Unknown,
                network_source: NetworkSource::DefaultConfiguration,
                stage: "rpc",
                code: "selected_rpc_unavailable",
                message: "selected RPC could not be reached or verified against the bundled deployment manifest",
            },
        );
        let default_failure =
            serde_json::to_value(&default_failure).expect("failure report should serialize");
        assert_eq!(
            default_failure["network"]["source"],
            "default_configuration"
        );

        let unavailable = failure_report(
            Some(123),
            StatusFailure {
                network: None,
                chain_id: None,
                wallet: WalletSelection::Unknown,
                network_source: NetworkSource::Unavailable,
                stage: "configuration",
                code: "configuration_unavailable",
                message: "local configuration could not be read or validated",
            },
        );
        let unavailable =
            serde_json::to_value(&unavailable).expect("failure report should serialize");
        assert_eq!(unavailable["network"]["source"], "unavailable");
        assert_eq!(unavailable["network"]["id"], Value::Null);
    }

    #[test]
    fn failure_report_is_versioned_and_safe() {
        let report = failure_report(
            Some(123),
            StatusFailure {
                network: Some(Network::Testnet),
                chain_id: Some(1439),
                wallet: WalletSelection::Selected(Address::with_last_byte(0x41)),
                network_source: NetworkSource::LocalConfiguration,
                stage: "rpc",
                code: "selected_rpc_unavailable",
                message: "selected RPC could not be reached or verified against the bundled deployment manifest",
            },
        );
        let text = serde_json::to_string(&report).expect("failure report should serialize");
        assert!(!text.contains('\u{001b}'));
        assert!(!text.contains("http://") && !text.contains("https://"));
        let value: Value = serde_json::from_str(&text).expect("failure report should be JSON");
        assert_eq!(value["schema"], SCHEMA);
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"]["stage"], "rpc");
        assert_eq!(value["error"]["code"], "selected_rpc_unavailable");
        assert_eq!(value["network"]["id"], "testnet");
        assert_eq!(value["network"]["source"], "local_configuration");
        assert_eq!(value["attempt_started_at"]["unix_seconds"], 123);
        assert_eq!(value["observed_at"], Value::Null);
        assert_eq!(value["wallet"]["selection"], "selected");
        assert_eq!(
            value["wallet"]["address"],
            format!("{:#x}", Address::with_last_byte(0x41))
        );
        assert_eq!(value["block"], Value::Null);
        assert_eq!(value["balances"]["native"]["status"], "unavailable");
        assert_eq!(value["rewards"]["state"], "not_inferred");
    }

    #[test]
    fn unverified_token_never_reports_an_observed_balance() {
        let mut verification = fake_verification();
        verification.token_verified = false;
        let report = report_json_with_verification(
            &fake_snapshot(),
            Some(Address::with_last_byte(0x41)),
            &verification,
        );
        assert_eq!(report["balances"]["ast"]["value"], Value::Null);
        assert_eq!(report["balances"]["ast"]["status"], "unavailable");
        assert_eq!(
            report["balances"]["ast"]["error"]["code"],
            "ast_token_unverified"
        );
    }

    #[test]
    fn observed_timestamp_errors_and_future_block_time_are_unknown() {
        let manifest = fake_manifest();
        let verification = fake_verification();
        let snapshot = fake_snapshot();
        let no_clock = serde_json::to_value(report_from_snapshot(
            Some(100),
            None,
            Network::Testnet,
            NetworkSource::LocalConfiguration,
            &manifest,
            &verification,
            Some(Address::with_last_byte(0x41)),
            &snapshot,
        ))
        .expect("report should serialize");
        assert_eq!(no_clock["observed_at"], Value::Null);
        assert_eq!(no_clock["block"]["age_seconds"], Value::Null);

        let mut future_snapshot = fake_snapshot();
        future_snapshot.block.timestamp = 200;
        let future = serde_json::to_value(report_from_snapshot(
            Some(100),
            Some(150),
            Network::Testnet,
            NetworkSource::LocalConfiguration,
            &manifest,
            &verification,
            Some(Address::with_last_byte(0x41)),
            &future_snapshot,
        ))
        .expect("report should serialize");
        assert_eq!(future["block"]["age_seconds"], Value::Null);

        let mut past_snapshot = fake_snapshot();
        past_snapshot.block.timestamp = 200;
        let past = serde_json::to_value(report_from_snapshot(
            Some(100),
            Some(300),
            Network::Testnet,
            NetworkSource::LocalConfiguration,
            &manifest,
            &verification,
            Some(Address::with_last_byte(0x41)),
            &past_snapshot,
        ))
        .expect("report should serialize");
        assert_eq!(past["block"]["age_seconds"], 100);
    }

    fn assert_no_float_numbers(value: &Value) {
        match value {
            Value::Number(number) => assert!(!number.is_f64(), "report contains a float: {number}"),
            Value::Array(items) => {
                for item in items {
                    assert_no_float_numbers(item);
                }
            }
            Value::Object(fields) => {
                for field in fields.values() {
                    assert_no_float_numbers(field);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn report_is_pure_json_without_terminal_controls_or_floats() {
        let report = report_json(&fake_snapshot(), Some(Address::with_last_byte(0x41)));
        let text = serde_json::to_string_pretty(&report).expect("report should serialize");
        assert!(!text.contains('\u{001b}'));
        assert!(!text.contains('\r'));
        assert!(!text.contains('\u{009b}'));
        let parsed: Value = serde_json::from_str(&text).expect("report should be JSON");
        assert!(parsed.is_object());
        assert_no_float_numbers(&parsed);
    }
}
