use anyhow::{Context, Result};
use serde::Serialize;
use std::io::{self, Write};

pub(crate) const SCHEMA: &str = "astatine-capabilities-v1";
pub(crate) const SCHEMA_VERSION: u32 = 1;

const REPORTED_REVISION_ENV: Option<&str> = option_env!("ASTATINE_SOURCE_REVISION");

#[derive(Serialize)]
struct CapabilityReport {
    schema: &'static str,
    schema_version: u32,
    miner_version: &'static str,
    binary: &'static str,
    build: BuildIdentity,
    contract: Contract,
    consent: Consent,
    discovery: Discovery,
    operations: &'static [Operation],
    boundaries: &'static [Boundary],
}

#[derive(Serialize)]
struct BuildIdentity {
    reported_repository: &'static str,
    reported_revision: &'static str,
    reported_revision_source: &'static str,
    release_identity: &'static str,
    verification: &'static str,
}

#[derive(Serialize)]
struct Contract {
    compatibility: &'static str,
    operation_set: &'static str,
    operation_absence: &'static str,
    unknown_fields: &'static str,
}

#[derive(Serialize)]
struct Consent {
    capabilities_endpoint_grants_authority: bool,
    operator_presence: &'static str,
    terminal_prompt_attestation: &'static str,
}

#[derive(Serialize)]
struct Discovery {
    command: &'static str,
    network_access: bool,
    wallet_access: bool,
    local_state_access: bool,
    state_writes: bool,
    interactive: bool,
    spending: bool,
}

#[derive(Serialize)]
struct Operation {
    id: &'static str,
    command: &'static str,
    summary: &'static str,
    availability: &'static str,
    json_output: &'static str,
    access: Access,
}

#[derive(Serialize)]
struct Access {
    network: &'static str,
    network_scope: &'static str,
    /// Networks this operation may run against (data-driven; the Kit admits
    /// only an operator-asserted network listed here — no hardcoded
    /// network gate on either side).
    networks: &'static [&'static str],
    wallet: &'static str,
    wallet_unlock: &'static str,
    local_state: &'static str,
    explicit_output_file: bool,
    interactive: &'static str,
    spending: bool,
    future_authority: bool,
    spending_confirmation: &'static str,
    authorization: &'static str,
}

#[derive(Serialize)]
struct Boundary {
    id: &'static str,
    availability: &'static str,
    requirement: &'static str,
    summary: &'static str,
}

const NO_ACCESS: Access = Access {
    network: "none",
    network_scope: "none",
    networks: &[],
    wallet: "none",
    wallet_unlock: "not_required",
    local_state: "none",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    future_authority: false,
    spending_confirmation: "none",
    authorization: "none",
};

const LOCAL_READ_ACCESS: Access = Access {
    network: "none",
    network_scope: "none",
    networks: &[],
    wallet: "none",
    wallet_unlock: "not_required",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    future_authority: false,
    spending_confirmation: "none",
    authorization: "none",
};

const RPC_READ_ACCESS: Access = Access {
    network: "rpc",
    network_scope: "rpc",
    networks: &[],
    wallet: "none",
    wallet_unlock: "not_required",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    future_authority: false,
    spending_confirmation: "none",
    authorization: "none",
};

const RPC_PUBLIC_READ_ACCESS: Access = Access {
    network: "rpc",
    network_scope: "rpc",
    networks: &[],
    wallet: "public_address",
    wallet_unlock: "not_required",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    future_authority: false,
    spending_confirmation: "none",
    authorization: "none",
};

const RPC_PUBLIC_READ_ONLY_ACCESS: Access = Access {
    network: "rpc",
    network_scope: "rpc",
    networks: &[],
    wallet: "public_address",
    wallet_unlock: "not_required",
    local_state: "read",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    future_authority: false,
    spending_confirmation: "none",
    authorization: "none",
};

const COMPUTE_ONLY_ACCESS: Access = Access {
    network: "rpc",
    network_scope: "verified_testnet_mining_deployment",
    networks: &["testnet"],
    wallet: "public_address",
    wallet_unlock: "not_required",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    future_authority: false,
    spending_confirmation: "none",
    authorization: "none",
};

const BOUNDED_RUN_ACCESS: Access = Access {
    network: "rpc",
    network_scope: "verified_testnet_mining_deployment",
    networks: &["testnet"],
    wallet: "public_address",
    wallet_unlock: "controlling_terminal_when_signing",
    local_state: "read_write",
    explicit_output_file: true,
    interactive: "required",
    spending: true,
    future_authority: false,
    spending_confirmation: "conditional",
    authorization: "persisted_policy_or_interactive_confirmation",
};

const BENCHMARK_ACCESS: Access = Access {
    network: "none",
    network_scope: "none",
    networks: &[],
    wallet: "none",
    wallet_unlock: "not_required",
    local_state: "none",
    explicit_output_file: true,
    interactive: "none",
    spending: false,
    future_authority: false,
    spending_confirmation: "none",
    authorization: "none",
};

const RECOVERY_ACCESS: Access = Access {
    network: "rpc",
    network_scope: "verified_testnet_mining_deployment",
    networks: &["testnet"],
    wallet: "public_address",
    wallet_unlock: "not_required",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    future_authority: false,
    spending_confirmation: "none",
    authorization: "none",
};

const WALLET_ADDRESS_ACCESS: Access = Access {
    network: "none",
    network_scope: "none",
    networks: &[],
    wallet: "public_address",
    wallet_unlock: "not_required",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    future_authority: false,
    spending_confirmation: "none",
    authorization: "none",
};

const NETWORK_ACCESS: Access = Access {
    network: "none",
    network_scope: "none",
    networks: &[],
    wallet: "none",
    wallet_unlock: "not_required",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "conditional",
    spending: false,
    future_authority: false,
    spending_confirmation: "none",
    authorization: "local_operator",
};

const INIT_ACCESS: Access = Access {
    network: "rpc",
    network_scope: "rpc",
    networks: &[],
    wallet: "create_or_import",
    wallet_unlock: "controlling_terminal_when_entering_wallet_secrets",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "required",
    spending: false,
    future_authority: true,
    spending_confirmation: "conditional",
    authorization: "local_operator",
};

const PAID_MINING_ACCESS: Access = Access {
    network: "rpc",
    network_scope: "verified_testnet_mining_deployment",
    networks: &["testnet"],
    wallet: "unlock",
    wallet_unlock: "controlling_terminal_when_signing",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "conditional",
    spending: true,
    future_authority: false,
    spending_confirmation: "conditional",
    authorization: "persisted_policy_or_interactive_confirmation",
};

const WALLET_SECRET_ACCESS: Access = Access {
    network: "none",
    network_scope: "none",
    networks: &[],
    wallet: "secret_material",
    wallet_unlock: "controlling_terminal_when_entering_wallet_secrets",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "required",
    spending: false,
    future_authority: false,
    spending_confirmation: "none",
    authorization: "local_operator",
};

const SET_RPC_ACCESS: Access = Access {
    network: "rpc",
    network_scope: "rpc",
    networks: &[],
    wallet: "none",
    wallet_unlock: "not_required",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "conditional",
    spending: false,
    future_authority: false,
    spending_confirmation: "none",
    authorization: "local_operator",
};

const OPERATIONS: &[Operation] = &[
    Operation {
        id: "version",
        command: "astatine --version",
        summary: "Print the self-reported package version; this is not authenticated release provenance.",
        availability: "available",
        json_output: "none",
        access: NO_ACCESS,
    },
    Operation {
        id: "help",
        command: "astatine --help",
        summary: "Print top-level or per-command help without network, wallet, or state access.",
        availability: "available",
        json_output: "none",
        access: NO_ACCESS,
    },
    Operation {
        id: "capabilities",
        command: "astatine capabilities --json",
        summary: "Print this versioned capability-discovery report without network, wallet, local-state, prompt, or spending access. Build identity is self-reported and unverified.",
        availability: "available",
        json_output: "stdout",
        access: NO_ACCESS,
    },
    Operation {
        id: "get_rpc",
        command: "astatine get rpc [--network NETWORK]",
        summary: "Print the selected network's active and fallback RPC metadata from local configuration and the bundled deployment manifest without connecting.",
        availability: "available",
        json_output: "none",
        access: LOCAL_READ_ACCESS,
    },
    Operation {
        id: "devices",
        command: "astatine devices",
        summary: "Enumerate compute adapters and run local GPU SHA-256d self-tests without RPC, wallet, or transaction access.",
        availability: "available",
        json_output: "none",
        access: NO_ACCESS,
    },
    Operation {
        id: "benchmark",
        command: "astatine benchmark [OPTIONS]",
        summary: "Measure local canonical SHA-256d throughput; writes a JSON report only when --output-json PATH is supplied.",
        availability: "available",
        json_output: "optional_file",
        access: BENCHMARK_ACCESS,
    },
    Operation {
        id: "compute_only_mine",
        command: "astatine mine --compute-only",
        summary: "Hash verified work without unlocking a wallet, changing a spending session, signing, or broadcasting. Requires the configured public wallet address and a verified Testnet mining deployment; no wallet unlock or transaction occurs.",
        availability: "available",
        json_output: "none",
        access: COMPUTE_ONLY_ACCESS,
    },
    Operation {
        id: "bounded_run",
        command: "astatine mine --max-duration-secs SECS --max-spend-inj INJ --output-json PATH",
        summary: "Run a bounded paid Testnet session with miner-enforced duration/spend caps and a structured sessions-v1 JSON report; requires per-run sessions, Testnet, interactive wallet unlock via /dev/tty, and explicit max-spend<=ceiling.",
        availability: "operator_only",
        json_output: "optional_file",
        access: BOUNDED_RUN_ACCESS,
    },
    Operation {
        id: "status",
        command: "astatine status",
        summary: "Print a human-readable block, balance, and node snapshot from the selected RPC.",
        availability: "available",
        json_output: "none",
        access: RPC_PUBLIC_READ_ACCESS,
    },
    Operation {
        id: "status_json",
        command: "astatine status --json",
        summary: "Print a versioned JSON status snapshot from the selected primary RPC without prompts or explicit local-state modification, using a validation-only configuration read. JSON mode does not initialize the bundled archival endpoint. Values are selected-RPC observations; finality and earnings are not inferred.",
        availability: "available",
        json_output: "stdout",
        access: RPC_PUBLIC_READ_ONLY_ACCESS,
    },
    Operation {
        id: "rewards",
        command: "astatine rewards",
        summary: "Print the selected RPC's AST token balance for the configured wallet address.",
        availability: "available",
        json_output: "none",
        access: RPC_PUBLIC_READ_ACCESS,
    },
    Operation {
        id: "nodes",
        command: "astatine nodes",
        summary: "Print node state obtained from the selected RPC; this command is not offline.",
        availability: "available",
        json_output: "none",
        access: RPC_READ_ACCESS,
    },
    Operation {
        id: "recover",
        command: "astatine recover",
        summary: "Reconcile unresolved Testnet transactions from the authenticated journal and selected RPC; recovery never unlocks, signs, or broadcasts, but may update journal state. Requires a verified Testnet mining deployment.",
        availability: "available",
        json_output: "none",
        access: RECOVERY_ACCESS,
    },
    Operation {
        id: "wallet_address",
        command: "astatine wallet address",
        summary: "Print the configured public address and validate its encrypted keystore; redirected output is plain address text without the QR code.",
        availability: "available",
        json_output: "none",
        access: WALLET_ADDRESS_ACCESS,
    },
    Operation {
        id: "init",
        command: "astatine init [OPTIONS]",
        summary: "Configure the wallet, network, RPC, CPU budget, reserve, confirmation depth, and spending policy. Init creates no transaction; setup prompts are interactive, while spending confirmation is requested only when the wallet or policy changes. It may persist future spending authority plus configuration, keystore, and journal state.",
        availability: "operator_only",
        json_output: "none",
        access: INIT_ACCESS,
    },
    Operation {
        id: "paid_mine",
        command: "astatine mine",
        summary: "Paid mining may sign and broadcast proof or finalization transactions. An approved schema-v2 per-run policy can authorize a full safe-cap run without another spending-consent prompt; reduced caps and legacy schema-v1 sessions require interactive confirmation. Wallet unlock still requires a controlling terminal when signing. Terminal prompts verify input transport only and do not attest human presence.",
        availability: "operator_only",
        json_output: "none",
        access: PAID_MINING_ACCESS,
    },
    Operation {
        id: "new_session_mine",
        command: "astatine mine --new-session",
        summary: "Legacy mode: explicitly authorize a new spending session after prior spending. In legacy schema-v1 mode this prompts; under an approved schema-v2 per-run policy the explicit run uses the persisted policy. Wallet unlock still requires a controlling terminal when signing.",
        availability: "operator_only",
        json_output: "none",
        access: PAID_MINING_ACCESS,
    },
    Operation {
        id: "wallet_create",
        command: "astatine wallet create",
        summary: "Create an encrypted local keystore using hidden controlling-terminal prompts; redirected creation is refused.",
        availability: "operator_only",
        json_output: "none",
        access: WALLET_SECRET_ACCESS,
    },
    Operation {
        id: "wallet_import",
        command: "astatine wallet import [--keystore PATH] [--derivation-path PATH]",
        summary: "Import a mnemonic or encrypted Ethereum V3 keystore using hidden controlling-terminal prompts and write a local keystore.",
        availability: "operator_only",
        json_output: "none",
        access: WALLET_SECRET_ACCESS,
    },
    Operation {
        id: "network_use",
        command: "astatine network use testnet|mainnet",
        summary: "Persist the selected network; changing networks with an approved per-run policy requires interactive confirmation and revokes that approval.",
        availability: "operator_only",
        json_output: "none",
        access: NETWORK_ACCESS,
    },
    Operation {
        id: "set_rpc",
        command: "astatine set rpc [URL|default] [--network NETWORK]",
        summary: "Validate and persist a custom RPC, or restore the bundled default; omitting the URL prompts interactively.",
        availability: "operator_only",
        json_output: "none",
        access: SET_RPC_ACCESS,
    },
];

const BOUNDARIES: &[Boundary] = &[
    Boundary {
        id: "paid_mining",
        availability: "operator_only",
        requirement: "interactive_local_operator",
        summary: "Paid mining signs and broadcasts transactions. An approved schema-v2 per-run policy can open a full safe-cap run without another spending-consent prompt, but reduced caps and legacy session changes require an interactive terminal for stdin and stdout. Wallet unlock uses a controlling-terminal hidden prompt when signing. Redirected spending consent fails closed. Terminal prompts do not attest human presence, and a same-OS-user process able to allocate a PTY and supply inputs can satisfy them.",
    },
    Boundary {
        id: "wallet_secret_operations",
        availability: "operator_only",
        requirement: "controlling_terminal",
        summary: "Wallet creation and import use hidden controlling-terminal prompts and refuse redirected creation. This report never reads or includes wallet, keystore, mnemonic, password, or journal data.",
    },
    Boundary {
        id: "install_update",
        availability: "unavailable",
        requirement: "manual_operator_procedure",
        summary: "The miner provides no self-updater, installer, or automatic rollback. Installing or replacing a binary is a manual operator procedure outside this interface.",
    },
    Boundary {
        id: "automatic_reward_forwarding",
        availability: "unavailable",
        requirement: "not_supported",
        summary: "--send-rewards-to is rejected because selected-RPC reward evidence cannot authorize an AST transfer.",
    },
    Boundary {
        id: "mainnet_transaction_signing",
        availability: "unavailable",
        requirement: "testnet_only",
        summary: "Mainnet transaction signing is disabled; the bundled mining deployment targets Injective Testnet.",
    },
    Boundary {
        id: "daemon_or_event_stream",
        availability: "unavailable",
        requirement: "not_implemented",
        summary: "No daemon, socket, event stream, cached offline status, or background agent runtime is provided.",
    },
    Boundary {
        id: "authenticated_rpc_data",
        availability: "unavailable",
        requirement: "selected_rpc_trust",
        summary: "Chain state, receipts, balances, and reward evidence are trusted from the selected RPC and are not cryptographically authenticated by the miner.",
    },
    Boundary {
        id: "authenticated_release_identity",
        availability: "unavailable",
        requirement: "external_verification_required",
        summary: "Package version and build revision fields are self-reported metadata. This report does not authenticate a release, tag, artifact, source checkout, or build provenance; verify release identity externally.",
    },
];

fn reported_revision() -> &'static str {
    REPORTED_REVISION_ENV
        .filter(|value| !value.is_empty())
        .unwrap_or("unknown")
}

fn reported_revision_source() -> &'static str {
    if REPORTED_REVISION_ENV.is_some_and(|value| !value.is_empty()) {
        "compile_time_environment"
    } else {
        "unknown"
    }
}

fn report() -> CapabilityReport {
    CapabilityReport {
        schema: SCHEMA,
        schema_version: SCHEMA_VERSION,
        miner_version: env!("CARGO_PKG_VERSION"),
        binary: "astatine",
        build: BuildIdentity {
            reported_repository: env!("ASTATINE_RELEASE_REPOSITORY"),
            reported_revision: reported_revision(),
            reported_revision_source: reported_revision_source(),
            release_identity: "unverified",
            verification: "external_required",
        },
        contract: Contract {
            compatibility: "additive_after_publication",
            operation_set: "documented_leaf_commands_for_this_build",
            operation_absence: "not_asserted",
            unknown_fields: "ignore",
        },
        consent: Consent {
            capabilities_endpoint_grants_authority: false,
            operator_presence: "unverified",
            terminal_prompt_attestation: "not_established",
        },
        discovery: Discovery {
            command: "astatine capabilities --json",
            network_access: false,
            wallet_access: false,
            local_state_access: false,
            state_writes: false,
            interactive: false,
            spending: false,
        },
        operations: OPERATIONS,
        boundaries: BOUNDARIES,
    }
}

pub(crate) fn run(json: bool) -> Result<()> {
    if json { write_json() } else { write_human() }
}

fn write_json() -> Result<()> {
    let serialized =
        serde_json::to_vec_pretty(&report()).context("serialize capability discovery report")?;
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&serialized)
        .context("write capability discovery report")?;
    stdout
        .write_all(b"\n")
        .context("write capability discovery report")?;
    stdout.flush().context("flush capability discovery report")
}

fn write_human() -> Result<()> {
    println!(
        "Astatine {} capability discovery",
        env!("CARGO_PKG_VERSION")
    );
    println!("Schema: {SCHEMA} (version {SCHEMA_VERSION})");
    println!("Machine-readable output: astatine capabilities --json");
    println!(
        "This interface performs no network, wallet, local-state, prompt, or spending action."
    );
    println!(
        "Build and release identity are self-reported and unverified; verify them externally."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        BOUNDARIES, OPERATIONS, SCHEMA, SCHEMA_VERSION, report, reported_revision,
        reported_revision_source,
    };
    use serde_json::Value;

    fn report_json() -> Value {
        serde_json::to_value(report()).expect("capability report should serialize")
    }

    fn operation<'a>(report: &'a Value, id: &str) -> &'a Value {
        report["operations"]
            .as_array()
            .expect("operations should be an array")
            .iter()
            .find(|operation| operation["id"] == id)
            .unwrap_or_else(|| panic!("missing operation {id}"))
    }

    fn boundary<'a>(report: &'a Value, id: &str) -> &'a Value {
        report["boundaries"]
            .as_array()
            .expect("boundaries should be an array")
            .iter()
            .find(|boundary| boundary["id"] == id)
            .unwrap_or_else(|| panic!("missing boundary {id}"))
    }

    fn assert_no_terminal_controls(value: &Value) {
        match value {
            Value::String(text) => {
                assert!(
                    !text.chars().any(|ch| ch.is_control()),
                    "report string contains a terminal control character: {text:?}"
                );
                assert!(
                    !text.contains('\u{009b}'),
                    "report string contains a C1 control character: {text:?}"
                );
            }
            Value::Array(items) => {
                for item in items {
                    assert_no_terminal_controls(item);
                }
            }
            Value::Object(fields) => {
                for (key, field) in fields {
                    assert!(
                        !key.chars().any(|ch| ch.is_control()),
                        "report key contains a terminal control character: {key:?}"
                    );
                    assert_no_terminal_controls(field);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn schema_and_miner_version_are_stable_and_actual() {
        let report = report_json();
        assert_eq!(report["schema"], SCHEMA);
        assert_eq!(report["schema_version"], SCHEMA_VERSION);
        assert_eq!(report["miner_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(report["binary"], "astatine");
        assert_eq!(
            report["discovery"]["command"],
            "astatine capabilities --json"
        );
        assert_eq!(
            report["operations"]
                .as_array()
                .expect("operations should be an array")
                .len(),
            OPERATIONS.len()
        );
        assert_eq!(
            report["boundaries"]
                .as_array()
                .expect("boundaries should be an array")
                .len(),
            BOUNDARIES.len()
        );
    }

    #[test]
    fn build_identity_is_self_reported_and_unverified() {
        let report = report_json();
        assert_eq!(report["build"]["reported_revision"], reported_revision());
        assert_eq!(
            report["build"]["reported_revision_source"],
            reported_revision_source()
        );
        assert!(
            !report["build"]["reported_repository"]
                .as_str()
                .expect("reported repository should be a string")
                .is_empty()
        );
        assert_eq!(report["build"]["release_identity"], "unverified");
        assert_eq!(report["build"]["verification"], "external_required");
        if reported_revision() == "unknown" {
            assert_eq!(reported_revision_source(), "unknown");
        } else {
            assert_eq!(reported_revision_source(), "compile_time_environment");
        }
        assert_eq!(
            boundary(&report, "authenticated_release_identity")["availability"],
            "unavailable"
        );
        assert!(
            !serde_json::to_string(&report)
                .expect("report should serialize")
                .contains("unreleased"),
            "release status must not be frozen into emitted metadata"
        );
    }

    #[test]
    fn contract_and_consent_are_explicit() {
        let report = report_json();
        assert_eq!(
            report["contract"]["compatibility"],
            "additive_after_publication"
        );
        assert_eq!(
            report["contract"]["operation_set"],
            "documented_leaf_commands_for_this_build"
        );
        assert_eq!(report["contract"]["operation_absence"], "not_asserted");
        assert_eq!(report["contract"]["unknown_fields"], "ignore");
        assert_eq!(
            report["consent"]["capabilities_endpoint_grants_authority"],
            false
        );
        assert_eq!(report["consent"]["operator_presence"], "unverified");
        assert_eq!(
            report["consent"]["terminal_prompt_attestation"],
            "not_established"
        );
        let rendered = serde_json::to_string(&report).expect("report should serialize");
        assert!(!rendered.contains("agent_can_grant"));
        assert!(
            !rendered
                .to_ascii_lowercase()
                .contains("no agent can grant consent")
        );
    }

    #[test]
    fn report_is_pure_json_without_terminal_controls() {
        let rendered = serde_json::to_string_pretty(&report()).expect("report should serialize");
        let parsed = serde_json::from_str::<Value>(&rendered).expect("report should be valid JSON");
        assert!(rendered.starts_with('{'));
        assert!(rendered.ends_with('}'));
        assert!(!rendered.contains('\u{001b}'), "report contains ANSI ESC");
        assert_no_terminal_controls(&parsed);
    }

    #[test]
    fn discovery_command_is_offline_non_interactive_and_non_spending() {
        let report = report_json();
        let discovery = &report["discovery"];
        assert_eq!(discovery["network_access"], false);
        assert_eq!(discovery["wallet_access"], false);
        assert_eq!(discovery["local_state_access"], false);
        assert_eq!(discovery["state_writes"], false);
        assert_eq!(discovery["interactive"], false);
        assert_eq!(discovery["spending"], false);

        for operation in report["operations"]
            .as_array()
            .expect("operations should be an array")
        {
            let id = operation["id"]
                .as_str()
                .expect("operation id should be a string");
            assert!(!id.is_empty());
            assert!(
                operation["command"]
                    .as_str()
                    .expect("operation command should be a string")
                    .starts_with("astatine "),
                "operation {id} must name an astatine command"
            );
            assert!(
                !operation["summary"]
                    .as_str()
                    .expect("operation summary should be a string")
                    .is_empty()
            );
            assert!(matches!(
                operation["availability"].as_str(),
                Some("available" | "operator_only")
            ));
            assert!(matches!(
                operation["json_output"].as_str(),
                Some("none" | "stdout" | "optional_file")
            ));
            assert!(matches!(
                operation["access"]["network"].as_str(),
                Some("none" | "rpc")
            ));
            assert!(matches!(
                operation["access"]["network_scope"].as_str(),
                Some("none" | "rpc" | "verified_testnet_mining_deployment")
            ));
            assert!(matches!(
                operation["access"]["wallet"].as_str(),
                Some("none" | "public_address" | "create_or_import" | "secret_material" | "unlock")
            ));
            assert!(matches!(
                operation["access"]["wallet_unlock"].as_str(),
                Some(
                    "not_required"
                        | "controlling_terminal_when_signing"
                        | "controlling_terminal_when_entering_wallet_secrets"
                )
            ));
            assert!(matches!(
                operation["access"]["local_state"].as_str(),
                Some("none" | "read" | "read_write")
            ));
            assert!(matches!(
                operation["access"]["interactive"].as_str(),
                Some("none" | "conditional" | "required")
            ));
            assert!(matches!(
                operation["access"]["spending_confirmation"].as_str(),
                Some("none" | "conditional" | "required")
            ));
            assert!(matches!(
                operation["access"]["authorization"].as_str(),
                Some("none" | "local_operator" | "persisted_policy_or_interactive_confirmation")
            ));
        }
    }

    #[test]
    fn paid_mining_distinguishes_persisted_policy_from_conditional_confirmation() {
        let report = report_json();
        for id in ["paid_mine", "new_session_mine"] {
            let operation = operation(&report, id);
            assert_eq!(operation["availability"], "operator_only", "{id}");
            assert_eq!(operation["access"]["spending"], true, "{id}");
            assert_eq!(operation["access"]["future_authority"], false, "{id}");
            assert_eq!(
                operation["access"]["spending_confirmation"], "conditional",
                "{id}"
            );
            assert_eq!(
                operation["access"]["authorization"],
                "persisted_policy_or_interactive_confirmation",
                "{id}"
            );
            assert_eq!(operation["access"]["wallet"], "unlock", "{id}");
            assert_eq!(
                operation["access"]["wallet_unlock"], "controlling_terminal_when_signing",
                "{id}"
            );
            assert_eq!(operation["access"]["interactive"], "conditional", "{id}");
            assert_eq!(
                operation["access"]["network_scope"], "verified_testnet_mining_deployment",
                "{id}"
            );
        }
    }

    #[test]
    fn bounded_run_advertises_miner_enforced_bounds() {
        // B8: distinct bounded-capable build advertises `bounded_run` with
        // --max-duration-secs/--max-spend-inj/--output-json, spending, TTY
        // unlock, explicit output file, and no future authority. Published
        // `.9` (5800129) predates the flags and shares only the banner, so
        // banner-identical builds are distinguished by this advertisement,
        // never by the banner alone.
        let report = report_json();
        let bounded = operation(&report, "bounded_run");
        assert_eq!(bounded["availability"], "operator_only");
        assert_eq!(
            bounded["command"],
            "astatine mine --max-duration-secs SECS --max-spend-inj INJ --output-json PATH"
        );
        assert_eq!(bounded["access"]["spending"], true);
        assert_eq!(bounded["access"]["future_authority"], false);
        assert_eq!(bounded["access"]["spending_confirmation"], "conditional");
        assert_eq!(
            bounded["access"]["authorization"],
            "persisted_policy_or_interactive_confirmation"
        );
        assert_eq!(bounded["access"]["wallet"], "public_address");
        assert_eq!(
            bounded["access"]["wallet_unlock"],
            "controlling_terminal_when_signing"
        );
        // Data-driven network coverage (no hardcoded network gate): the
        // operator-asserted network must be listed here.
        assert_eq!(
            bounded["access"]["networks"],
            serde_json::json!(["testnet"])
        );
        assert_eq!(bounded["access"]["interactive"], "required");
        assert_eq!(bounded["access"]["explicit_output_file"], true);
        assert_eq!(
            bounded["access"]["network_scope"],
            "verified_testnet_mining_deployment"
        );
    }

    #[test]
    fn init_separates_future_authority_from_immediate_spending() {
        let report = report_json();
        let init = operation(&report, "init");
        assert_eq!(init["access"]["spending"], false);
        assert_eq!(init["access"]["future_authority"], true);
        assert_eq!(init["access"]["spending_confirmation"], "conditional");
        assert_eq!(init["access"]["interactive"], "required");
        assert_eq!(init["access"]["authorization"], "local_operator");
        assert_eq!(
            init["access"]["wallet_unlock"],
            "controlling_terminal_when_entering_wallet_secrets"
        );

        for operation in report["operations"]
            .as_array()
            .expect("operations should be an array")
        {
            if operation["availability"] == "available" {
                assert_eq!(
                    operation["access"]["spending"], false,
                    "an available operation must not spend"
                );
                assert_eq!(
                    operation["access"]["future_authority"], false,
                    "an available operation must not persist future spending authority"
                );
            }
        }
    }

    #[test]
    fn compute_only_requires_public_wallet_and_verified_deployment_scope() {
        let report = report_json();
        let compute_only = operation(&report, "compute_only_mine");
        assert_eq!(compute_only["access"]["network"], "rpc");
        assert_eq!(
            compute_only["access"]["network_scope"],
            "verified_testnet_mining_deployment"
        );
        assert_eq!(compute_only["access"]["wallet"], "public_address");
        assert_eq!(compute_only["access"]["wallet_unlock"], "not_required");
        assert_eq!(compute_only["access"]["spending"], false);
        assert_eq!(compute_only["access"]["interactive"], "none");
    }

    #[test]
    fn status_json_is_available_read_only_and_selected_rpc_scoped() {
        let report = report_json();
        let status_json = operation(&report, "status_json");
        assert_eq!(status_json["availability"], "available");
        assert_eq!(status_json["json_output"], "stdout");
        assert_eq!(status_json["access"]["network"], "rpc");
        assert_eq!(status_json["access"]["wallet"], "public_address");
        assert_eq!(status_json["access"]["local_state"], "read");
        assert_eq!(status_json["access"]["interactive"], "none");
        assert_eq!(status_json["access"]["spending"], false);
        assert_eq!(status_json["access"]["future_authority"], false);
        let summary = status_json["summary"]
            .as_str()
            .expect("status summary should be a string");
        assert!(summary.contains("selected primary RPC"));
        assert!(summary.contains("archival"));
        assert!(
            report["boundaries"]
                .as_array()
                .expect("boundaries should be an array")
                .iter()
                .all(|boundary| boundary["id"] != "machine_readable_status"),
            "structured status is now available"
        );
    }

    #[test]
    fn legacy_config_store_load_operations_advertise_read_write_local_state() {
        // get_rpc, human status, rewards, nodes, wallet_address, and
        // compute_only_mine reach ConfigStore::load (wallet_address also
        // reaches read_keystore); that legacy loader can chmod an existing
        // configuration root on Unix. status_json uses the validation-only
        // loader instead.
        let report = report_json();
        for id in [
            "get_rpc",
            "status",
            "rewards",
            "nodes",
            "wallet_address",
            "compute_only_mine",
        ] {
            assert_eq!(
                operation(&report, id)["access"]["local_state"],
                "read_write",
                "{id} reaches a repairing configuration loader"
            );
        }
        assert_eq!(
            operation(&report, "status_json")["access"]["local_state"],
            "read"
        );
        for id in ["version", "help", "capabilities", "devices"] {
            assert_eq!(
                operation(&report, id)["access"]["local_state"],
                "none",
                "{id} must remain stateless"
            );
        }
    }

    #[test]
    fn unavailable_boundaries_are_explicit() {
        let report = report_json();
        for (id, requirement) in [
            ("install_update", "manual_operator_procedure"),
            ("automatic_reward_forwarding", "not_supported"),
            ("mainnet_transaction_signing", "testnet_only"),
            ("daemon_or_event_stream", "not_implemented"),
            ("authenticated_rpc_data", "selected_rpc_trust"),
            (
                "authenticated_release_identity",
                "external_verification_required",
            ),
        ] {
            let boundary = boundary(&report, id);
            assert_eq!(boundary["availability"], "unavailable", "{id}");
            assert_eq!(boundary["requirement"], requirement, "{id}");
        }

        for boundary in report["boundaries"]
            .as_array()
            .expect("boundaries should be an array")
        {
            assert!(matches!(
                boundary["availability"].as_str(),
                Some("operator_only" | "unavailable")
            ));
            assert!(
                !boundary["summary"]
                    .as_str()
                    .expect("boundary summary should be a string")
                    .is_empty()
            );
        }
    }
}
