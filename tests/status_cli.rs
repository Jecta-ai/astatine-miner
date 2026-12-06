#![cfg(unix)]

use serde_json::Value;
use std::{
    env, fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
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
    #[cfg(windows)]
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
            #[cfg(windows)]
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

    fn write_config(&self, rpc: &str, wallet_address: Option<&str>) {
        self.write_config_with_mode(rpc, wallet_address, 0o700);
    }

    fn write_config_with_mode(&self, rpc: &str, wallet_address: Option<&str>, mode: u32) {
        let config_dir = self.config_dir();
        fs::create_dir_all(&config_dir).expect("create fake configuration directory");
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(mode))
            .expect("set fake configuration directory mode");
        let wallet = wallet_address
            .map(|address| format!("wallet_address = \"{address}\"\n"))
            .unwrap_or_default();
        let config_path = config_dir.join("config.toml");
        fs::write(
            &config_path,
            format!(
                "schema_version = 2\nnetwork = \"testnet\"\n{wallet}cpu_threads = 1\nminimum_reserve_inj = \"0.1\"\nper_session_spending_limit_inj = \"1\"\ntestnet_rpc = \"{rpc}\"\ntransaction_confirmations = 12\n"
            ),
        )
        .expect("write fake configuration");
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))
            .expect("set fake configuration mode");
    }

    fn write_invalid_config(&self) {
        let config_dir = self.config_dir();
        fs::create_dir_all(&config_dir).expect("create fake configuration directory");
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700))
            .expect("set fake configuration directory mode");
        let config_path = config_dir.join("config.toml");
        fs::write(&config_path, "ASTATINE_TEST_SENTINEL = true\n[invalid\n")
            .expect("write invalid test configuration");
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))
            .expect("set invalid configuration mode");
    }

    fn dir_mode(&self) -> u32 {
        fs::metadata(self.config_dir())
            .expect("inspect fake configuration directory")
            .permissions()
            .mode()
            & 0o7777
    }

    fn entries(&self) -> Vec<PathBuf> {
        let mut entries = Vec::new();
        collect_entries(&self.config_dir(), &mut entries);
        entries.sort();
        entries
    }
}

fn collect_entries(path: &Path, entries: &mut Vec<PathBuf>) {
    let Ok(reader) = fs::read_dir(path) else {
        return;
    };
    for entry in reader {
        let entry = entry.expect("read disposable state entry");
        let path = entry.path();
        entries.push(path.clone());
        if path.is_dir() {
            collect_entries(&path, entries);
        }
    }
}

fn unused_loopback_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind temporary loopback port");
    let port = listener.local_addr().expect("read loopback port").port();
    drop(listener);
    format!("http://127.0.0.1:{port}")
}

struct MockRpc {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockRpc {
    fn start() -> Self {
        Self::start_with_delay(Duration::ZERO)
    }

    fn start_with_delay(delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock RPC");
        listener
            .set_nonblocking(true)
            .expect("make mock RPC nonblocking");
        let url = format!(
            "http://{}",
            listener.local_addr().expect("read mock RPC address")
        );
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let delay_pending = Arc::new(AtomicBool::new(delay > Duration::ZERO));
        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = handle_mock_request(&mut stream, delay, Arc::clone(&delay_pending));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockRpc {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_mock_request(
    stream: &mut std::net::TcpStream,
    delay: Duration,
    delay_pending: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let mut request = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let count = stream.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..count]);
        let Some(header_end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") else {
            continue;
        };
        let headers = String::from_utf8_lossy(&request[..header_end]);
        let content_length = headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if request.len() >= header_end + 4 + content_length {
            break;
        }
    }
    let body_start = request
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .map(|position| position + 4)
        .unwrap_or(0);
    let body = &request[body_start..];
    let call: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let method = call["method"].as_str().unwrap_or("");
    if method == "eth_getBalance" && delay_pending.swap(false, Ordering::AcqRel) {
        thread::sleep(delay);
    }
    let result = match method {
        "eth_chainId" => Value::String("0x59f".to_owned()),
        "eth_blockNumber" => Value::String("0x2a".to_owned()),
        "eth_getBlockByNumber" => {
            let number = call["params"][0].as_str().unwrap_or("0x2a").to_owned();
            serde_json::json!({
                "number": number,
                "timestamp": "0x6553f100",
                "hash": "0x0000000000000000000000000000000000000000000000000000000000000042",
            })
        }
        "eth_getCode" => Value::String("0x".to_owned()),
        "eth_getBalance" => Value::String("0x1234".to_owned()),
        _ => {
            let response = serde_json::json!({
                "jsonrpc": "2.0",
                "id": call["id"].clone(),
                "error": {"code": -32601, "message": "unexpected mock method"},
            });
            let response = serde_json::to_vec(&response).expect("serialize mock error");
            write_mock_response(stream, &response)?;
            return Ok(());
        }
    };
    let response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": call["id"].clone(),
        "result": result,
    });
    let response = serde_json::to_vec(&response).expect("serialize mock response");
    write_mock_response(stream, &response)
}

fn write_mock_response(stream: &mut std::net::TcpStream, body: &[u8]) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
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
fn status_json_success_formats_base_units_and_selected_rpc_metadata() {
    let state = IsolatedState::new();
    let rpc = MockRpc::start();
    state.write_config(&rpc.url, Some("0x0000000000000000000000000000000000000041"));
    let before = state.entries();
    let mode_before = state.dir_mode();
    let config_before = fs::read(state.config_dir().join("config.toml")).expect("read fake config");

    let mut command = state.command();
    command.args(["status", "--json"]);
    let output = run_with_timeout(command);

    assert!(
        output.status.success(),
        "status --json failed: {}",
        stderr_text(&output)
    );
    let stdout = stdout_text(&output);
    assert_no_ansi(&stdout, "status --json stdout");
    let stderr = stderr_text(&output);
    assert_no_ansi(&stderr, "status --json stderr");
    assert!(!stderr.contains("http://") && !stderr.contains("https://"));
    assert!(!stdout.contains('\r'), "status --json stdout contains CR");
    assert!(!stdout.contains("127.0.0.1"));
    let report: Value =
        serde_json::from_str(stdout.trim()).expect("status --json should emit valid JSON");
    assert_eq!(report["schema"], "astatine-status-v1");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["miner_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["ok"], true);
    assert_eq!(report["error"], Value::Null);
    assert_eq!(report["network"]["id"], "testnet");
    assert_eq!(report["network"]["chain_id"], 1439);
    assert_eq!(report["network"]["source"], "local_configuration");
    let attempt_started = report["attempt_started_at"]["unix_seconds"]
        .as_u64()
        .expect("attempt start should be present");
    let observed = report["observed_at"]["unix_seconds"]
        .as_u64()
        .expect("observation time should be present");
    assert!(observed >= attempt_started);
    assert_eq!(
        report["observed_at"]["unit"],
        "seconds_since_unix_epoch_utc"
    );
    assert_eq!(report["wallet"]["selection"], "selected");
    assert_eq!(
        report["wallet"]["address"],
        "0x0000000000000000000000000000000000000041"
    );
    assert_eq!(report["observation"]["source"], "selected_rpc");
    assert_eq!(report["observation"]["finality"], "unverified");
    assert_eq!(report["observation"]["independent_proof"], "not_provided");
    assert_eq!(report["miner_process"]["state"], "unknown");
    assert_eq!(report["transactions"]["state"], "unknown");
    assert_eq!(report["rewards"]["state"], "not_inferred");
    assert_eq!(report["block"]["number"], 42);
    assert_eq!(
        report["block"]["timestamp"]["unit"],
        "seconds_since_unix_epoch_utc"
    );
    let block_timestamp = report["block"]["timestamp"]["unix_seconds"]
        .as_u64()
        .expect("block timestamp should be present");
    assert_eq!(report["block"]["age_seconds"], observed - block_timestamp);
    assert_eq!(report["balances"]["native"]["value"], "4660");
    assert_eq!(report["balances"]["native"]["status"], "observed");
    assert_eq!(report["balances"]["native"]["decimals"], 18);
    assert_eq!(report["balances"]["native"]["base_unit"], "wei");
    assert_eq!(report["balances"]["ast"]["status"], "unavailable");
    assert_eq!(
        report["balances"]["ast"]["error"]["code"],
        "ast_token_unverified"
    );
    assert_eq!(report["nodes"].as_array().unwrap().len(), 9);
    assert!(
        report["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|node| node["state"] == Value::Null)
    );
    assert_eq!(state.entries(), before, "status --json changed local state");
    assert_eq!(state.dir_mode(), mode_before);
    assert_eq!(
        fs::read(state.config_dir().join("config.toml")).expect("read fake config"),
        config_before
    );
}

#[test]
fn status_json_rpc_failure_is_safe_structured_and_stateless() {
    let state = IsolatedState::new();
    let rpc = unused_loopback_url();
    state.write_config(&rpc, None);
    let before = state.entries();
    let mode_before = state.dir_mode();
    let config_before =
        fs::read_to_string(state.config_dir().join("config.toml")).expect("read fake config");

    let mut command = state.command();
    command.args(["status", "--json"]);
    let output = run_with_timeout(command);

    assert!(
        !output.status.success(),
        "status --json must fail when the selected RPC is unavailable"
    );
    let stdout = stdout_text(&output);
    assert_no_ansi(&stdout, "status --json stdout");
    assert!(!stdout.contains('\r'), "status --json stdout contains CR");
    assert!(
        !stdout.contains("127.0.0.1"),
        "status --json leaked the selected RPC address"
    );
    assert!(
        !stdout.contains("http://") && !stdout.contains("https://"),
        "status --json leaked an RPC URL"
    );
    let report: Value =
        serde_json::from_str(stdout.trim()).expect("status --json should emit valid JSON");
    assert_eq!(report["schema"], "astatine-status-v1");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["miner_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["ok"], false);
    assert_eq!(report["error"]["stage"], "rpc");
    assert_eq!(report["error"]["code"], "selected_rpc_unavailable");
    assert_eq!(report["network"]["id"], "testnet");
    assert_eq!(report["network"]["chain_id"], 1439);
    assert!(
        report["attempt_started_at"]["unix_seconds"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(report["observed_at"], Value::Null);
    assert_eq!(report["wallet"]["selection"], "not_selected");
    assert_eq!(report["wallet"]["address"], Value::Null);
    assert_eq!(report["observation"]["source"], "none");
    assert_eq!(report["miner_process"]["state"], "unknown");
    assert_eq!(report["transactions"]["state"], "unknown");
    assert_eq!(report["rewards"]["state"], "not_inferred");
    assert_eq!(report["block"], Value::Null);
    assert_eq!(report["balances"]["native"]["status"], "unavailable");
    assert_eq!(report["balances"]["ast"]["status"], "unavailable");
    assert!(report["nodes"].as_array().unwrap().is_empty());

    assert_eq!(state.entries(), before, "status --json changed local state");
    assert_eq!(state.dir_mode(), mode_before);
    assert_eq!(
        fs::read_to_string(state.config_dir().join("config.toml")).expect("read fake config"),
        config_before,
        "status --json changed the configuration file"
    );
    assert!(
        !stderr_text(&output).contains("127.0.0.1"),
        "status --json stderr leaked the selected RPC address"
    );
}

#[test]
fn status_json_rpc_failure_preserves_selected_wallet() {
    let state = IsolatedState::new();
    let address = "0x0000000000000000000000000000000000000041";
    state.write_config(&unused_loopback_url(), Some(address));
    let before = state.entries();
    let mode_before = state.dir_mode();

    let mut command = state.command();
    command.args(["status", "--json"]);
    let output = run_with_timeout(command);

    assert!(!output.status.success());
    let stdout = stdout_text(&output);
    assert_no_ansi(&stdout, "status --json stdout");
    assert!(!stdout.contains("127.0.0.1") && !stdout.contains("http://"));
    let report: Value =
        serde_json::from_str(stdout.trim()).expect("status --json should emit valid JSON");
    assert_eq!(report["ok"], false);
    assert_eq!(report["error"]["code"], "selected_rpc_unavailable");
    assert_eq!(report["wallet"]["selection"], "selected");
    assert_eq!(report["wallet"]["address"], address);
    assert_eq!(report["observed_at"], Value::Null);
    assert_eq!(report["network"]["source"], "local_configuration");
    assert_eq!(state.entries(), before);
    assert_eq!(state.dir_mode(), mode_before);
}

#[test]
fn observed_at_is_captured_after_a_delayed_snapshot() {
    let state = IsolatedState::new();
    let rpc = MockRpc::start_with_delay(Duration::from_millis(1_200));
    state.write_config(&rpc.url, Some("0x0000000000000000000000000000000000000041"));

    let mut command = state.command();
    command.args(["status", "--json"]);
    let output = run_with_timeout(command);

    assert!(
        output.status.success(),
        "status --json failed: {}",
        stderr_text(&output)
    );
    let report: Value =
        serde_json::from_str(stdout_text(&output).trim()).expect("status --json should be JSON");
    let attempt_started = report["attempt_started_at"]["unix_seconds"]
        .as_u64()
        .expect("attempt start should be present");
    let observed = report["observed_at"]["unix_seconds"]
        .as_u64()
        .expect("observation time should be present");
    assert!(
        observed > attempt_started,
        "observed_at must be captured after the delayed snapshot"
    );
    let block_timestamp = report["block"]["timestamp"]["unix_seconds"]
        .as_u64()
        .expect("block timestamp should be present");
    assert_eq!(report["block"]["age_seconds"], observed - block_timestamp);
}

#[test]
fn status_json_refuses_public_config_directory_without_repair_or_rpc_fallback() {
    let state = IsolatedState::new();
    let rpc = unused_loopback_url();
    state.write_config_with_mode(&rpc, None, 0o755);
    let before = state.entries();
    let config_before = fs::read(state.config_dir().join("config.toml")).expect("read fake config");

    let mut command = state.command();
    command.args(["status", "--json"]);
    let output = run_with_timeout(command);

    assert!(
        !output.status.success(),
        "status --json must fail before RPC when the config directory is not private"
    );
    let stdout = stdout_text(&output);
    assert_no_ansi(&stdout, "status --json stdout");
    assert!(!stdout.contains("127.0.0.1") && !stdout.contains("http://"));
    let report: Value =
        serde_json::from_str(stdout.trim()).expect("status --json should emit valid JSON");
    assert_eq!(report["ok"], false);
    assert_eq!(report["error"]["stage"], "configuration");
    assert_eq!(report["error"]["code"], "configuration_unavailable");
    assert_eq!(report["network"]["id"], Value::Null);
    assert_eq!(report["network"]["source"], "unavailable");
    assert_eq!(report["wallet"]["selection"], "unknown");
    assert_eq!(
        state.dir_mode(),
        0o755,
        "read-only status repaired the directory"
    );
    assert_eq!(state.entries(), before, "read-only status changed state");
    assert_eq!(
        fs::read(state.config_dir().join("config.toml")).expect("read fake config"),
        config_before
    );
}

#[test]
fn status_json_config_failure_is_safe_structured_and_stateless() {
    let state = IsolatedState::new();
    state.write_invalid_config();
    let before = state.entries();
    let mode_before = state.dir_mode();

    let mut command = state.command();
    command.args(["status", "--json"]);
    let output = run_with_timeout(command);

    assert!(!output.status.success());
    let stdout = stdout_text(&output);
    assert_no_ansi(&stdout, "status --json stdout");
    assert!(!stdout.contains("ASTATINE_TEST_SENTINEL"));
    let report: Value =
        serde_json::from_str(stdout.trim()).expect("status --json should emit valid JSON");
    assert_eq!(report["schema"], "astatine-status-v1");
    assert_eq!(report["ok"], false);
    assert_eq!(report["error"]["stage"], "configuration");
    assert_eq!(report["error"]["code"], "configuration_unavailable");
    assert_eq!(report["network"]["id"], Value::Null);
    assert_eq!(report["network"]["chain_id"], Value::Null);
    assert!(
        report["attempt_started_at"]["unix_seconds"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(report["observed_at"], Value::Null);
    assert_eq!(report["wallet"]["selection"], "unknown");
    assert_eq!(report["wallet"]["address"], Value::Null);
    assert_eq!(report["balances"]["native"]["status"], "unavailable");
    assert_eq!(report["balances"]["ast"]["status"], "unavailable");
    assert_eq!(state.entries(), before, "status --json changed local state");
    assert_eq!(state.dir_mode(), mode_before);
}

#[test]
fn legacy_status_parser_and_human_path_are_preserved() {
    let state = IsolatedState::new();
    state.write_invalid_config();

    let mut help_command = state.command();
    help_command.args(["status", "--help"]);
    let help = run_with_timeout(help_command);
    assert!(help.status.success());
    let help_text = stdout_text(&help);
    assert!(help_text.contains("Show local miner status"));
    assert_no_ansi(&help_text, "status --help stdout");

    let mut legacy_command = state.command();
    legacy_command.arg("status");
    let legacy = run_with_timeout(legacy_command);
    assert!(
        !legacy.status.success(),
        "legacy status should still fail on invalid configuration"
    );
    let legacy_stdout = stdout_text(&legacy);
    assert!(
        legacy_stdout.is_empty(),
        "legacy status must not emit JSON or human diagnostics on stdout: {legacy_stdout}"
    );
}
