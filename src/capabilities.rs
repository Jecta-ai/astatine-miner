use anyhow::{Context, Result};
use serde::Serialize;
use std::io::{self, Write};

pub(crate) const SCHEMA: &str = "astatine-capabilities-v1";
pub(crate) const SCHEMA_VERSION: u32 = 1;

#[derive(Serialize)]
struct CapabilityReport {
    schema: &'static str,
    schema_version: u32,
    miner_version: &'static str,
    binary: &'static str,
    discovery: Discovery,
    operations: &'static [Operation],
    boundaries: &'static [Boundary],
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
    wallet: &'static str,
    local_state: &'static str,
    explicit_output_file: bool,
    interactive: &'static str,
    spending: bool,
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
    wallet: "none",
    local_state: "none",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    authorization: "none",
};

const LOCAL_READ_ACCESS: Access = Access {
    network: "none",
    wallet: "none",
    local_state: "read",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    authorization: "none",
};

const RPC_READ_ACCESS: Access = Access {
    network: "rpc",
    wallet: "none",
    local_state: "read",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    authorization: "none",
};

const RPC_PUBLIC_READ_ACCESS: Access = Access {
    network: "rpc",
    wallet: "public_address",
    local_state: "read",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    authorization: "none",
};

const BENCHMARK_ACCESS: Access = Access {
    network: "none",
    wallet: "none",
    local_state: "none",
    explicit_output_file: true,
    interactive: "none",
    spending: false,
    authorization: "none",
};

const RECOVERY_ACCESS: Access = Access {
    network: "rpc",
    wallet: "public_address",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    authorization: "none",
};

const WALLET_ADDRESS_ACCESS: Access = Access {
    network: "none",
    wallet: "public_address",
    local_state: "read",
    explicit_output_file: false,
    interactive: "none",
    spending: false,
    authorization: "none",
};

const NETWORK_ACCESS: Access = Access {
    network: "none",
    wallet: "none",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "conditional",
    spending: false,
    authorization: "local_operator",
};

const INIT_ACCESS: Access = Access {
    network: "rpc",
    wallet: "create_or_import",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "required",
    spending: true,
    authorization: "local_operator_spending",
};

const PAID_MINING_ACCESS: Access = Access {
    network: "rpc",
    wallet: "unlock",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "required",
    spending: true,
    authorization: "local_operator_spending",
};

const WALLET_SECRET_ACCESS: Access = Access {
    network: "none",
    wallet: "secret_material",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "required",
    spending: false,
    authorization: "local_operator",
};

const SET_RPC_ACCESS: Access = Access {
    network: "rpc",
    wallet: "none",
    local_state: "read_write",
    explicit_output_file: false,
    interactive: "conditional",
    spending: false,
    authorization: "local_operator",
};

const OPERATIONS: &[Operation] = &[
    Operation {
        id: "version",
        command: "astatine --version",
        summary: "Print the miner version.",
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
        summary: "Print this versioned capability-discovery report without network, wallet, local-state, prompt, or spending access.",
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
        summary: "Hash verified work without unlocking a wallet, changing a spending session, signing, or broadcasting; verified work requires the selected RPC.",
        availability: "available",
        json_output: "none",
        access: RPC_READ_ACCESS,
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
        summary: "Reconcile unresolved Testnet transactions from the authenticated journal and selected RPC; recovery never unlocks, signs, or broadcasts, but may update journal state.",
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
        summary: "Configure the wallet, network, RPC, CPU budget, reserve, confirmation depth, and spending policy; requires local interactive input and can write configuration, keystore, and journal state.",
        availability: "operator_only",
        json_output: "none",
        access: INIT_ACCESS,
    },
    Operation {
        id: "paid_mine",
        command: "astatine mine",
        summary: "Paid mining signs and broadcasts proof or finalization transactions under the persisted spending policy; each paid run requires local interactive consent and selected RPC access.",
        availability: "operator_only",
        json_output: "none",
        access: PAID_MINING_ACCESS,
    },
    Operation {
        id: "new_session_mine",
        command: "astatine mine --new-session",
        summary: "Legacy mode: explicitly authorize a new spending session after prior spending; requires local interactive consent.",
        availability: "operator_only",
        json_output: "none",
        access: PAID_MINING_ACCESS,
    },
    Operation {
        id: "wallet_create",
        command: "astatine wallet create",
        summary: "Create an encrypted local keystore using hidden interactive prompts; redirected creation is refused.",
        availability: "operator_only",
        json_output: "none",
        access: WALLET_SECRET_ACCESS,
    },
    Operation {
        id: "wallet_import",
        command: "astatine wallet import [--keystore PATH] [--derivation-path PATH]",
        summary: "Import a mnemonic or encrypted Ethereum V3 keystore using hidden interactive prompts and write a local keystore.",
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
        requirement: "interactive_tty_and_explicit_spending_approval",
        summary: "Paid mining signs and broadcasts transactions. It requires an interactive terminal for stdin and stdout; redirected input, pipes, and agent transports fail closed. This interface grants no spending approval.",
    },
    Boundary {
        id: "wallet_secret_operations",
        availability: "operator_only",
        requirement: "interactive_tty",
        summary: "Wallet creation and import use hidden prompts, require an interactive terminal, and refuse redirected stdin. This report never reads or includes wallet, keystore, mnemonic, password, or journal data.",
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
        id: "machine_readable_status",
        availability: "unavailable",
        requirement: "not_implemented",
        summary: "status, nodes, and rewards remain human-readable text and use the selected RPC; this interface adds no structured status output.",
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
];

fn report() -> CapabilityReport {
    CapabilityReport {
        schema: SCHEMA,
        schema_version: SCHEMA_VERSION,
        miner_version: env!("CARGO_PKG_VERSION"),
        binary: "astatine",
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{BOUNDARIES, OPERATIONS, SCHEMA, SCHEMA_VERSION, report};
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
                operation["access"]["wallet"].as_str(),
                Some("none" | "public_address" | "create_or_import" | "secret_material" | "unlock")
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
                operation["access"]["authorization"].as_str(),
                Some("none" | "local_operator" | "local_operator_spending")
            ));
        }
    }

    #[test]
    fn paid_and_wallet_secret_operations_are_operator_only() {
        let report = report_json();
        for id in [
            "init",
            "paid_mine",
            "new_session_mine",
            "wallet_create",
            "wallet_import",
        ] {
            let operation = operation(&report, id);
            assert_eq!(operation["availability"], "operator_only", "{id}");
            assert_eq!(operation["access"]["interactive"], "required", "{id}");
        }

        for id in ["paid_mine", "new_session_mine"] {
            let operation = operation(&report, id);
            assert_eq!(operation["access"]["spending"], true, "{id}");
            assert_eq!(
                operation["access"]["authorization"], "local_operator_spending",
                "{id}"
            );
        }

        for operation in report["operations"]
            .as_array()
            .expect("operations should be an array")
        {
            if operation["availability"] == "available" {
                assert_eq!(
                    operation["access"]["spending"], false,
                    "an available operation must not spend"
                );
            }
        }
    }

    #[test]
    fn unavailable_boundaries_are_explicit() {
        let report = report_json();
        for (id, requirement) in [
            ("install_update", "manual_operator_procedure"),
            ("automatic_reward_forwarding", "not_supported"),
            ("mainnet_transaction_signing", "testnet_only"),
            ("machine_readable_status", "not_implemented"),
            ("daemon_or_event_stream", "not_implemented"),
            ("authenticated_rpc_data", "selected_rpc_trust"),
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
