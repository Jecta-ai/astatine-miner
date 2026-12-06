use serde_json::Value;
use std::{
    env, fs,
    path::PathBuf,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_astatine");
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

struct IsolatedState {
    _temp: tempfile::TempDir,
    home: PathBuf,
    xdg_config: PathBuf,
    xdg_data: PathBuf,
    xdg_cache: PathBuf,
    appdata: PathBuf,
    temp_dir: PathBuf,
}

impl IsolatedState {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("create disposable test directory");
        let home = temp.path().join("home");
        let temp_dir = temp.path().join("tmp");
        fs::create_dir_all(&home).expect("create disposable HOME");
        fs::create_dir_all(&temp_dir).expect("create disposable TMPDIR");
        Self {
            home,
            xdg_config: temp.path().join("xdg-config"),
            xdg_data: temp.path().join("xdg-data"),
            xdg_cache: temp.path().join("xdg-cache"),
            appdata: temp.path().join("appdata"),
            temp_dir,
            _temp: temp,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(BIN);
        command
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env("XDG_DATA_HOME", &self.xdg_data)
            .env("XDG_CACHE_HOME", &self.xdg_cache)
            .env("TMPDIR", &self.temp_dir)
            .env("TMP", &self.temp_dir)
            .env("TEMP", &self.temp_dir);
        #[cfg(windows)]
        command
            .env("USERPROFILE", &self.home)
            .env("APPDATA", &self.appdata);
        for (key, _) in env::vars_os() {
            if key.to_string_lossy().starts_with("ASTATINE_") {
                command.env_remove(key);
            }
        }
        command
    }

    fn config_dir(&self) -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            self.home
                .join("Library")
                .join("Application Support")
                .join("Astatine")
        }
        #[cfg(windows)]
        {
            self.appdata.join("Astatine")
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            self.xdg_config.join("astatine")
        }
    }

    fn write_invalid_local_state(&self) {
        let config_dir = self.config_dir();
        fs::create_dir_all(&config_dir).expect("create fake configuration directory");
        fs::write(
            config_dir.join("config.toml"),
            "ASTATINE_TEST_SENTINEL = true\n[invalid\n",
        )
        .expect("write invalid test configuration");
        let wallet_dir = config_dir.join("wallets");
        fs::create_dir_all(&wallet_dir).expect("create fake wallet directory");
        fs::write(
            wallet_dir.join("0x0000000000000000000000000000000000000001.json"),
            "{\"sentinel\":\"not-a-real-wallet\"}",
        )
        .expect("write fake wallet fixture");
    }

    fn assert_no_state_created(&self) {
        assert!(
            fs::read_dir(&self.home)
                .expect("read disposable HOME")
                .next()
                .is_none(),
            "capability discovery created state under the disposable HOME"
        );
        for path in [
            &self.xdg_config,
            &self.xdg_data,
            &self.xdg_cache,
            &self.appdata,
        ] {
            assert!(
                !path.exists(),
                "capability discovery created {}",
                path.display()
            );
        }
        #[cfg(target_os = "macos")]
        assert!(
            !self.home.join("Library").exists(),
            "capability discovery created the macOS application-support tree"
        );
    }
}

fn run_with_timeout(mut command: Command) -> Output {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn astatine");
    let start = Instant::now();
    loop {
        if child.try_wait().expect("poll astatine process").is_some() {
            break;
        }
        if start.elapsed() > COMMAND_TIMEOUT {
            let _ = child.kill();
            let output = child.wait_with_output().expect("collect timed out output");
            panic!(
                "astatine command timed out; stdout: {}; stderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().expect("collect astatine output")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout should be UTF-8")
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr should be UTF-8")
}

fn assert_no_ansi(text: &str, stream: &str) {
    assert!(!text.contains('\u{001b}'), "{stream} contains ANSI ESC");
    assert!(!text.contains('\u{009b}'), "{stream} contains C1 CSI");
}

#[test]
fn capabilities_json_is_versioned_pure_and_offline() {
    let state = IsolatedState::new();
    let mut command = state.command();
    command.args(["capabilities", "--json"]);
    let output = run_with_timeout(command);

    assert!(
        output.status.success(),
        "capabilities --json failed: {}",
        stderr_text(&output)
    );
    let stdout = stdout_text(&output);
    assert_no_ansi(&stdout, "capabilities stdout");
    assert!(!stdout.contains('\r'), "capabilities stdout contains CR");
    assert!(
        stdout.trim_start().starts_with('{') && stdout.trim_end().ends_with('}'),
        "capabilities stdout is not a single JSON object: {stdout}"
    );

    let report: Value =
        serde_json::from_str(stdout.trim()).expect("capabilities output should be valid JSON");
    assert_eq!(report["schema"], "astatine-capabilities-v1");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["miner_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["binary"], "astatine");
    assert_eq!(
        report["discovery"]["command"],
        "astatine capabilities --json"
    );
    assert_eq!(report["discovery"]["network_access"], false);
    assert_eq!(report["discovery"]["wallet_access"], false);
    assert_eq!(report["discovery"]["local_state_access"], false);
    assert_eq!(report["discovery"]["state_writes"], false);
    assert_eq!(report["discovery"]["interactive"], false);
    assert_eq!(report["discovery"]["spending"], false);
    assert_eq!(report["build"]["release_identity"], "unverified");
    assert_eq!(report["build"]["verification"], "external_required");
    assert_eq!(
        report["consent"]["capabilities_endpoint_grants_authority"],
        false
    );
    assert_eq!(report["consent"]["operator_presence"], "unverified");
    assert_eq!(
        report["consent"]["terminal_prompt_attestation"],
        "not_established"
    );
    assert_eq!(
        report["contract"]["compatibility"],
        "additive_after_publication"
    );
    assert_eq!(report["contract"]["operation_absence"], "not_asserted");
    assert!(!stdout.contains("agent_can_grant"));
    assert!(
        !stdout.contains("unreleased"),
        "release status must not be frozen into emitted metadata"
    );

    let operations = report["operations"]
        .as_array()
        .expect("operations should be an array");
    let paid = operations
        .iter()
        .find(|operation| operation["id"] == "paid_mine")
        .expect("paid mining should be described");
    assert_eq!(paid["availability"], "operator_only");
    assert_eq!(paid["access"]["spending"], true);
    assert_eq!(paid["access"]["future_authority"], false);
    assert_eq!(paid["access"]["spending_confirmation"], "conditional");
    assert_eq!(paid["access"]["interactive"], "conditional");
    assert_eq!(
        paid["access"]["wallet_unlock"],
        "controlling_terminal_when_signing"
    );
    assert_eq!(
        paid["access"]["authorization"],
        "persisted_policy_or_interactive_confirmation"
    );
    assert_eq!(
        paid["access"]["network_scope"],
        "verified_testnet_mining_deployment"
    );

    let init = operations
        .iter()
        .find(|operation| operation["id"] == "init")
        .expect("init should be described");
    assert_eq!(init["access"]["spending"], false);
    assert_eq!(init["access"]["future_authority"], true);
    assert_eq!(init["access"]["spending_confirmation"], "conditional");
    assert_eq!(init["access"]["interactive"], "required");

    let compute_only = operations
        .iter()
        .find(|operation| operation["id"] == "compute_only_mine")
        .expect("compute-only mining should be described");
    assert_eq!(compute_only["access"]["network"], "rpc");
    assert_eq!(
        compute_only["access"]["network_scope"],
        "verified_testnet_mining_deployment"
    );
    assert_eq!(compute_only["access"]["wallet"], "public_address");
    assert_eq!(compute_only["access"]["wallet_unlock"], "not_required");

    let status_json = operations
        .iter()
        .find(|operation| operation["id"] == "status_json")
        .expect("structured status should be described");
    assert_eq!(status_json["json_output"], "stdout");
    assert_eq!(status_json["access"]["network"], "rpc");
    assert_eq!(status_json["access"]["spending"], false);
    assert_eq!(status_json["access"]["interactive"], "none");
    assert_eq!(status_json["access"]["local_state"], "read");

    // These commands reach ConfigStore::load (and wallet_address also reaches
    // read_keystore), which may repair configuration-directory metadata.
    for id in [
        "get_rpc",
        "status",
        "rewards",
        "nodes",
        "wallet_address",
        "compute_only_mine",
    ] {
        let operation = operations
            .iter()
            .find(|operation| operation["id"] == id)
            .unwrap_or_else(|| panic!("missing operation {id}"));
        assert_eq!(
            operation["access"]["local_state"], "read_write",
            "{id} reaches a repairing configuration loader"
        );
    }
    for id in ["version", "help", "capabilities", "devices"] {
        let operation = operations
            .iter()
            .find(|operation| operation["id"] == id)
            .unwrap_or_else(|| panic!("missing operation {id}"));
        assert_eq!(operation["access"]["local_state"], "none", "{id}");
    }

    let boundaries = report["boundaries"]
        .as_array()
        .expect("boundaries should be an array");
    let install = boundaries
        .iter()
        .find(|boundary| boundary["id"] == "install_update")
        .expect("install/update boundary should be described");
    assert_eq!(install["availability"], "unavailable");
    let release_identity = boundaries
        .iter()
        .find(|boundary| boundary["id"] == "authenticated_release_identity")
        .expect("release identity boundary should be described");
    assert_eq!(release_identity["availability"], "unavailable");
    assert!(
        !stdout
            .to_ascii_lowercase()
            .contains("self-update available"),
        "capability report must not claim an updater"
    );

    state.assert_no_state_created();
}

#[test]
fn capabilities_json_does_not_read_local_wallet_state_or_prompt() {
    let state = IsolatedState::new();
    state.write_invalid_local_state();

    let mut command = state.command();
    command.args(["capabilities", "--json"]);
    let output = run_with_timeout(command);

    assert!(
        output.status.success(),
        "capabilities --json should not read local configuration: {}",
        stderr_text(&output)
    );
    let stdout = stdout_text(&output);
    assert!(
        !stdout.contains("ASTATINE_TEST_SENTINEL"),
        "capability report read local configuration data"
    );
    assert!(
        !stdout.contains("not-a-real-wallet"),
        "capability report read local wallet fixture data"
    );
    let parsed: Value =
        serde_json::from_str(stdout.trim()).expect("capabilities output should remain valid JSON");
    assert_eq!(parsed["schema"], "astatine-capabilities-v1");

    assert_eq!(
        fs::read_to_string(state.config_dir().join("config.toml"))
            .expect("fake configuration should remain readable"),
        "ASTATINE_TEST_SENTINEL = true\n[invalid\n"
    );
}

#[test]
fn existing_argument_surface_and_human_output_remain_unchanged() {
    let state = IsolatedState::new();

    let mut version_command = state.command();
    version_command.arg("--version");
    let version = run_with_timeout(version_command);
    assert!(version.status.success());
    let version_text = stdout_text(&version);
    assert_eq!(
        version_text.trim(),
        format!("astatine {}", env!("CARGO_PKG_VERSION"))
    );
    assert_no_ansi(&version_text, "--version stdout");

    let mut mine_help_command = state.command();
    mine_help_command.args(["mine", "--help"]);
    let mine_help = run_with_timeout(mine_help_command);
    assert!(mine_help.status.success());
    let mine_help_text = stdout_text(&mine_help);
    assert!(mine_help_text.contains("--compute-only"));
    assert_no_ansi(&mine_help_text, "mine --help stdout");

    let mut unknown_command = state.command();
    unknown_command.arg("update");
    let unknown = run_with_timeout(unknown_command);
    assert!(
        !unknown.status.success(),
        "the existing CLI must still reject the absent update command"
    );

    let mut human_command = state.command();
    human_command.arg("capabilities");
    let human = run_with_timeout(human_command);
    assert!(human.status.success());
    let human_text = stdout_text(&human);
    assert!(human_text.contains("astatine capabilities --json"));
    assert_no_ansi(&human_text, "capabilities stdout");
    assert!(
        human_text.contains("performs no network, wallet, local-state, prompt, or spending action")
    );
}

#[test]
fn capabilities_json_matches_the_installed_binary_version() {
    let state = IsolatedState::new();

    let mut version_command = state.command();
    version_command.arg("--version");
    let version = run_with_timeout(version_command);
    assert!(version.status.success());
    let version_text = stdout_text(&version);

    let mut json_command = state.command();
    json_command.args(["capabilities", "--json"]);
    let json = run_with_timeout(json_command);
    assert!(json.status.success());
    let report: Value = serde_json::from_str(stdout_text(&json).trim())
        .expect("capabilities output should be valid JSON");
    assert_eq!(
        format!("astatine {}", report["miner_version"].as_str().unwrap()),
        version_text.trim()
    );
    assert_eq!(
        report["build"]["release_identity"], "unverified",
        "matching --version must not be treated as authenticated release provenance"
    );
}
