use crate::cli::Network;
use alloy_primitives::{Address, U256, hex};
use anyhow::{Context, Result, anyhow, bail};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(any(unix, windows))]
use std::fs::File;
use std::{
    env, fs,
    fs::OpenOptions,
    io::{Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tempfile::{NamedTempFile, PersistError};
use zeroize::Zeroizing;

const CONFIG_FILE: &str = "config.toml";
const MAX_CONFIG_BYTES: u64 = 16 * 1024;
const MAX_KEYSTORE_BYTES: u64 = 64 * 1024;
const MAX_TRANSACTION_JOURNAL_BYTES: u64 = 8 * 1024 * 1024;
const MAX_TRANSACTION_ARCHIVE_BYTES: u64 = 8 * 1024 * 1024;
const WEI_PER_INJ: u128 = 1_000_000_000_000_000_000;
const DEFAULT_TRANSACTION_CONFIRMATIONS: u8 = 2;
const MAX_TRANSACTION_CONFIRMATIONS: u8 = 12;
const LEGACY_CONFIG_SCHEMA_VERSION: u32 = 1;
const PER_RUN_CONFIG_SCHEMA_VERSION: u32 = 2;
const JOURNAL_LOCK_RETRY_ATTEMPTS: u32 = 20;
const JOURNAL_LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(10);

#[cfg(test)]
std::thread_local! {
    static JOURNAL_LOCK_RETRY_TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
static TEST_JOURNAL_ANCHORS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, Zeroizing<Vec<u8>>>>,
> = std::sync::OnceLock::new();

#[cfg(test)]
static TEST_JOURNAL_ANCHOR_WRITE_FAILURES: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, TestJournalAnchorWriteFailure>>,
> = std::sync::OnceLock::new();

#[cfg(test)]
#[derive(Clone, Copy)]
struct TestJournalAnchorWriteFailure {
    successful_writes: usize,
    after_persist: bool,
}

#[cfg(test)]
static TEST_ATOMIC_WRITE_FAILURES: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, AtomicWriteFailPoint>>,
> = std::sync::OnceLock::new();

#[cfg(all(test, unix))]
static TEST_ATOMIC_WRITE_PAUSE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, PathBuf>>,
> = std::sync::OnceLock::new();

#[cfg(all(test, unix))]
pub(crate) fn pause_atomic_write_before_rename_for_test(path: PathBuf, ready: PathBuf) {
    TEST_ATOMIC_WRITE_PAUSE
        .get_or_init(Default::default)
        .lock()
        .unwrap()
        .insert(path, ready);
}

#[cfg(test)]
static TEST_ARCHIVE_TAMPER_POINTS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, ArchiveTamperPoint>>,
> = std::sync::OnceLock::new();

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AtomicWriteFailPoint {
    BeforeWrite,
    BeforeFileSync,
    BeforeRename,
    AfterRename,
    BeforeDirectorySync,
    AfterDirectorySync,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ArchiveTamperPoint {
    AtomicWrite,
    WriteReadback,
    ArchiveRead,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub schema_version: u32,
    pub network: Network,
    pub wallet_address: Option<String>,
    pub cpu_threads: usize,
    pub minimum_reserve_inj: String,
    pub per_session_spending_limit_inj: String,
    #[serde(default)]
    pub testnet_rpc: Option<String>,
    #[serde(default)]
    pub mainnet_rpc: Option<String>,
    #[serde(default = "default_transaction_confirmations")]
    pub transaction_confirmations: u8,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: PER_RUN_CONFIG_SCHEMA_VERSION,
            network: Network::Testnet,
            wallet_address: None,
            cpu_threads: conservative_thread_budget(),
            minimum_reserve_inj: "0.1".to_owned(),
            per_session_spending_limit_inj: "1".to_owned(),
            testnet_rpc: None,
            mainnet_rpc: None,
            transaction_confirmations: DEFAULT_TRANSACTION_CONFIRMATIONS,
        }
    }
}

impl AppConfig {
    pub fn validate(&self) -> Result<()> {
        if !matches!(
            self.schema_version,
            LEGACY_CONFIG_SCHEMA_VERSION | PER_RUN_CONFIG_SCHEMA_VERSION
        ) {
            bail!(
                "unsupported configuration schema version {}",
                self.schema_version
            );
        }
        if !(1..=256).contains(&self.cpu_threads) {
            bail!("CPU thread budget must be in the range 1..=256");
        }
        parse_inj_wei(&self.minimum_reserve_inj)
            .context("minimum reserve must be a decimal INJ amount with at most 18 decimals")?;
        parse_inj_wei(&self.per_session_spending_limit_inj)
            .context("spending limit must be a decimal INJ amount with at most 18 decimals")?;
        if !(1..=MAX_TRANSACTION_CONFIRMATIONS).contains(&self.transaction_confirmations) {
            bail!(
                "transaction confirmation threshold must be within 1..={MAX_TRANSACTION_CONFIRMATIONS} blocks"
            );
        }
        if let Some(address) = &self.wallet_address {
            Address::from_str(address).context("configured wallet address is invalid")?;
        }
        if let Some(rpc) = &self.testnet_rpc {
            validate_rpc_url(rpc).context("Testnet RPC override is invalid")?;
        }
        if let Some(rpc) = &self.mainnet_rpc {
            validate_rpc_url(rpc).context("Mainnet RPC override is invalid")?;
        }
        Ok(())
    }

    pub fn rpc_override(&self, network: Network) -> Option<&str> {
        match network {
            Network::Testnet => self.testnet_rpc.as_deref(),
            Network::Mainnet => self.mainnet_rpc.as_deref(),
        }
    }

    pub fn set_rpc_override(&mut self, network: Network, rpc: Option<String>) {
        match network {
            Network::Testnet => self.testnet_rpc = rpc,
            Network::Mainnet => self.mainnet_rpc = rpc,
        }
    }

    pub fn per_run_sessions_enabled(&self) -> bool {
        self.schema_version >= PER_RUN_CONFIG_SCHEMA_VERSION
    }
}

pub fn validate_rpc_url(endpoint: &str) -> Result<Url> {
    if endpoint.is_empty() || endpoint.len() > 4096 {
        bail!("RPC URL is empty or exceeds the supported length");
    }
    let url = Url::parse(endpoint).context("parse RPC URL")?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("RPC URL must not embed username or password credentials");
    }
    if url.fragment().is_some() {
        bail!("RPC URL must not contain a fragment");
    }
    let host = url.host_str().context("RPC URL must include a host")?;
    match url.scheme() {
        "https" => {}
        "http" if is_loopback_host(host) => {}
        "http" => bail!("remote RPC endpoints must use HTTPS"),
        _ => bail!("RPC URL scheme must be HTTP or HTTPS"),
    }
    Ok(url)
}

fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    host.parse::<IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

fn default_transaction_confirmations() -> u8 {
    DEFAULT_TRANSACTION_CONFIRMATIONS
}

/// Validate the same private Linux qualification boundary enforced by
/// `support/linux/qualify-production-journal.py`, then optionally require the
/// unlocked provider used by authenticated restart tests. This is compiled only
/// into Linux test binaries; no environment switch is present in production.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn validate_private_native_test_context(
    root: Option<&Path>,
    require_provider: bool,
) -> Result<()> {
    use std::{
        os::unix::fs::MetadataExt,
        process::{Command, Stdio},
    };

    const QUALIFICATION_MODE: &str = "ASTATINE_QUALIFICATION_MODE";
    if env::var("ASTATINE_DISPOSABLE_CREDENTIAL_STORE").as_deref() != Ok("1") {
        bail!("refusing native credential access without the disposable-store marker");
    }
    let mode = env::var(QUALIFICATION_MODE)
        .context("refusing native credential access without qualification mode")?;
    if !matches!(
        mode.as_str(),
        "provider" | "locked" | "no-default" | "missing"
    ) {
        bail!("refusing native credential access in an unsupported qualification mode");
    }
    if mode == "provider"
        && env::var("ASTATINE_REQUIRE_NATIVE_CREDENTIAL_STORE").as_deref() != Ok("1")
    {
        bail!("native provider mode requires the exact required-provider marker");
    }
    if require_provider && mode != "provider" {
        bail!("native journal tests require the explicitly required provider mode");
    }
    if mode != "provider" && env::var_os("ASTATINE_REQUIRE_NATIVE_CREDENTIAL_STORE").is_some() {
        bail!("refusing an unexpected native-provider requirement outside provider mode");
    }

    for variable in [
        "DBUS_STARTER_ADDRESS",
        "DBUS_STARTER_BUS_TYPE",
        "DBUS_SESSION_BUS_PID",
        "GNOME_KEYRING_CONTROL",
        "GNOME_KEYRING_PID",
        "SSH_AUTH_SOCK",
    ] {
        if env::var_os(variable).is_some() {
            bail!("refusing native credential access with ambient session-service state");
        }
    }

    let tmp = env::var_os("TMPDIR")
        .map(PathBuf::from)
        .context("refusing native credential access without private TMPDIR")?;
    if !tmp.is_absolute() || tmp.parent().is_none() {
        bail!("refusing native credential access with an invalid private TMPDIR");
    }
    let work_root = tmp.parent().expect("validated TMPDIR parent");
    if !work_root
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("astatine-linux-qualification."))
    {
        bail!("refusing native credential access outside the private qualification layout");
    }
    ensure_private_test_directory(work_root)?;
    ensure_private_test_directory(&work_root.join("home"))?;
    ensure_private_test_directory(&work_root.join("home/.config"))?;
    ensure_private_test_directory(&work_root.join("home/.local"))?;
    ensure_private_test_directory(&work_root.join("home/.local/share"))?;
    ensure_private_test_directory(&work_root.join("home/.cache"))?;
    ensure_private_test_directory(&work_root.join("runtime"))?;
    ensure_private_test_directory(&work_root.join("tmp"))?;
    ensure_private_test_directory(&work_root.join("bus"))?;
    if fs::canonicalize(work_root).ok().as_deref() != Some(work_root)
        || fs::canonicalize(&tmp).ok().as_deref() != Some(tmp.as_path())
        || tmp != work_root.join("tmp")
    {
        bail!("refusing native credential access through a non-canonical private layout");
    }

    for variable in [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_RUNTIME_DIR",
    ] {
        let directory = env::var_os(variable)
            .map(PathBuf::from)
            .with_context(|| format!("refusing native credential access without {variable}"))?;
        if !directory.is_absolute() {
            bail!("refusing native credential access with a relative private directory");
        }
        ensure_private_test_directory(&directory)?;
        let canonical =
            fs::canonicalize(&directory).context("inspect private qualification directory")?;
        if canonical != directory || !canonical.starts_with(work_root) {
            bail!("refusing native credential access outside the private qualification root");
        }
    }

    if let Some(root) = root {
        let canonical_root =
            fs::canonicalize(root).context("inspect isolated native-checkpoint data root")?;
        if canonical_root == tmp || !canonical_root.starts_with(&tmp) {
            bail!("refusing native checkpoint outside the private temporary directory");
        }
        ensure_private_test_directory(&canonical_root)?;
    }

    let bus_dir = work_root.join("bus");
    let bus_address = env::var("DBUS_SESSION_BUS_ADDRESS")
        .context("refusing native credential access without the private D-Bus address")?;
    let socket = private_dbus_socket_path(&bus_address, &bus_dir)?;
    let socket_metadata =
        fs::symlink_metadata(&socket).context("inspect private qualification D-Bus socket")?;
    use std::os::unix::fs::FileTypeExt;
    if !socket_metadata.file_type().is_socket()
        || socket_metadata.uid() != unsafe { libc::geteuid() }
        || fs::canonicalize(&socket).ok().as_deref() != Some(socket.as_path())
    {
        bail!("refusing native credential access through a non-private D-Bus socket");
    }

    let call_gdbus = |arguments: &[&str]| -> Result<String> {
        let output = Command::new("gdbus")
            .args(["call", "--session"])
            .args(arguments)
            .stdin(Stdio::null())
            .output()
            .context("query the private qualification Secret Service")?;
        if !output.status.success() {
            bail!("private qualification Secret Service query failed");
        }
        String::from_utf8(output.stdout)
            .context("private qualification Secret Service returned non-UTF-8 output")
    };
    let owner = call_gdbus(&[
        "--dest",
        "org.freedesktop.DBus",
        "--object-path",
        "/org/freedesktop/DBus",
        "--method",
        "org.freedesktop.DBus.NameHasOwner",
        "org.freedesktop.secrets",
    ])?;
    let owns_service = owner.trim() == "(true,)";
    let has_service = owns_service;
    if (mode == "missing" && has_service) || (mode != "missing" && !has_service) {
        bail!("private D-Bus Secret Service state does not match qualification mode");
    }
    if mode != "missing" {
        let alias = call_gdbus(&[
            "--dest",
            "org.freedesktop.secrets",
            "--object-path",
            "/org/freedesktop/secrets",
            "--method",
            "org.freedesktop.Secret.Service.ReadAlias",
            "default",
        ])?;
        let collection = alias
            .split_once("objectpath '")
            .and_then(|(_, value)| value.split_once('\''))
            .map(|(path, _)| path)
            .context("private Secret Service returned no default collection")?;
        if mode == "no-default" {
            if collection != "/" {
                bail!("private Secret Service unexpectedly has a default collection");
            }
        } else {
            if !collection.starts_with("/org/freedesktop/secrets/collection/") {
                bail!("private Secret Service returned an invalid default collection");
            }
            let locked = call_gdbus(&[
                "--dest",
                "org.freedesktop.secrets",
                "--object-path",
                collection,
                "--method",
                "org.freedesktop.DBus.Properties.Get",
                "org.freedesktop.Secret.Collection",
                "Locked",
            ])?;
            let is_locked = locked.contains("true");
            if (mode == "provider" && is_locked) || (mode == "locked" && !is_locked) {
                bail!("private Secret Service lock state does not match qualification mode");
            }
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
fn ensure_private_test_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::symlink_metadata(path).context("inspect private qualification directory")?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o700
    {
        bail!("refusing native credential access through a non-private directory");
    }
    Ok(())
}

#[cfg(all(test, unix))]
fn private_dbus_socket_path(address: &str, bus_dir: &Path) -> Result<PathBuf> {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    let mut transports = address.split(';');
    let transport = transports
        .next()
        .context("private D-Bus address is empty")?;
    if transports.next().is_some() {
        bail!("refusing a multi-transport D-Bus address");
    }
    let (kind, parameters) = transport
        .split_once(':')
        .context("private D-Bus address is malformed")?;
    if kind != "unix" {
        bail!("refusing a non-Unix qualification D-Bus transport");
    }
    let mut socket_path = None;
    let mut has_guid = false;
    for parameter in parameters.split(',') {
        let (name, value) = parameter
            .split_once('=')
            .context("private D-Bus address parameter is malformed")?;
        match name {
            "path" if socket_path.is_none() => {
                let bytes = value.as_bytes();
                let mut decoded = Vec::with_capacity(bytes.len());
                let mut index = 0;
                while index < bytes.len() {
                    if bytes[index] == b'%' {
                        if index + 2 >= bytes.len() {
                            bail!("private D-Bus socket path has invalid escaping");
                        }
                        let high = (bytes[index + 1] as char).to_digit(16);
                        let low = (bytes[index + 2] as char).to_digit(16);
                        let (Some(high), Some(low)) = (high, low) else {
                            bail!("private D-Bus socket path has invalid escaping");
                        };
                        decoded.push(((high << 4) | low) as u8);
                        index += 3;
                    } else {
                        decoded.push(bytes[index]);
                        index += 1;
                    }
                }
                socket_path = Some(PathBuf::from(OsString::from_vec(decoded)));
            }
            "guid" if !has_guid => {
                if value.len() != 32 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    bail!("private D-Bus GUID is malformed");
                }
                has_guid = true;
            }
            _ => bail!("refusing an unsupported private D-Bus address parameter"),
        }
    }
    let socket = socket_path.context("private D-Bus address has no socket path")?;
    if !has_guid {
        bail!("private D-Bus address has no GUID");
    }
    if !socket.is_absolute()
        || socket
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
        || socket.parent() != Some(bus_dir)
    {
        bail!("refusing a D-Bus socket outside the private qualification bus directory");
    }
    Ok(socket)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConfigProvenance {
    DefaultConfiguration,
    LocalConfiguration,
}

#[derive(Debug)]
pub(crate) struct ReadOnlyConfig {
    pub(crate) config: AppConfig,
    pub(crate) provenance: ConfigProvenance,
}

impl ReadOnlyConfig {
    fn defaults() -> Self {
        Self {
            config: AppConfig::default(),
            provenance: ConfigProvenance::DefaultConfiguration,
        }
    }

    fn local(config: AppConfig) -> Self {
        Self {
            config,
            provenance: ConfigProvenance::LocalConfiguration,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ConfigStore {
    root: PathBuf,
    anchor_scope: Arc<OnceLock<std::result::Result<String, String>>>,
    #[cfg(all(test, target_os = "linux"))]
    native_anchor_for_test: bool,
}

impl ConfigStore {
    pub fn system_default() -> Result<Self> {
        Ok(Self {
            root: system_config_dir()?,
            anchor_scope: Arc::new(OnceLock::new()),
            #[cfg(all(test, target_os = "linux"))]
            native_anchor_for_test: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn at_root(root: PathBuf) -> Self {
        #[cfg(windows)]
        {
            // Test harness: when a caller passes an existing isolated
            // temporary directory directly (the historical pattern), upgrade
            // it best-effort to the protected owner/system DACL so the body
            // exercises the production creation path. Failures are ignored;
            // production validation still fails closed. Rejection tests must
            // use `at_raw_root` to bypass this upgrade.
            let _ = secure_windows_existing_test_directory(&root);
        }
        Self {
            root,
            anchor_scope: Arc::new(OnceLock::new()),
            #[cfg(target_os = "linux")]
            native_anchor_for_test: false,
        }
    }

    #[cfg(all(test, windows))]
    pub(crate) fn at_raw_root(root: PathBuf) -> Self {
        Self {
            root,
            anchor_scope: Arc::new(OnceLock::new()),
        }
    }

    /// Use the real Linux Secret Service checkpoint for an isolated test root.
    ///
    /// This path exists only in the test binary. It requires the private
    /// qualification-session layout and an unlocked provider before enabling
    /// native checkpoint reads or writes; marker variables by themselves are
    /// not accepted as evidence of isolation.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn at_root_with_native_journal_anchor_for_test(root: PathBuf) -> Result<Self> {
        validate_private_native_test_context(Some(&root), true)?;
        Ok(Self {
            root,
            anchor_scope: Arc::new(OnceLock::new()),
            native_anchor_for_test: true,
        })
    }

    pub fn wallet_dir(&self) -> PathBuf {
        self.root.join("wallets")
    }

    pub fn prepare_wallet_dir(&self) -> Result<PathBuf> {
        ensure_private_directory(&self.root)?;
        let directory = self.wallet_dir();
        ensure_private_directory(&directory)?;
        Ok(directory)
    }

    pub fn load(&self) -> Result<AppConfig> {
        let path = self.root.join(CONFIG_FILE);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(AppConfig::default());
            }
            Err(error) => return Err(error).context("inspect configuration file"),
        }
        ensure_private_directory(&self.root)?;
        parse_config_bytes(read_regular_limited(&path, MAX_CONFIG_BYTES, true)?)
    }

    /// Read configuration without creating directories or repairing permissions.
    ///
    /// Existing state must already satisfy the private-storage guardrails. A
    /// missing configuration file keeps the established default semantics and
    /// does not create the storage root.
    pub(crate) fn load_read_only(&self) -> Result<ReadOnlyConfig> {
        match fs::symlink_metadata(&self.root) {
            Ok(_) => validate_private_directory_read_only(&self.root)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ReadOnlyConfig::defaults());
            }
            Err(error) => return Err(error).context("inspect private storage directory"),
        }
        let path = self.root.join(CONFIG_FILE);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ReadOnlyConfig::defaults());
            }
            Err(error) => return Err(error).context("inspect configuration file"),
        }
        Ok(ReadOnlyConfig::local(parse_config_bytes(
            read_regular_limited(&path, MAX_CONFIG_BYTES, true)?,
        )?))
    }

    pub fn save(&self, config: &AppConfig) -> Result<()> {
        config.validate()?;
        ensure_private_directory(&self.root)?;
        let mut text = toml::to_string_pretty(config).context("serialize configuration")?;
        text.push('\n');
        atomic_write(&self.root.join(CONFIG_FILE), text.as_bytes(), true)
            .context("atomically write configuration")
    }

    pub fn keystore_path(&self, address: Address) -> PathBuf {
        self.wallet_dir()
            .join(format!("{:#x}.json", address).to_ascii_lowercase())
    }

    pub fn read_keystore(&self, address: Address) -> Result<Vec<u8>> {
        let path = self.keystore_path(address);
        ensure_private_directory(&self.root)?;
        ensure_private_directory(&self.wallet_dir())?;
        let contents = read_regular_limited(&path, MAX_KEYSTORE_BYTES, true)
            .context("read encrypted wallet file")?;
        if contents.is_empty() {
            bail!("wallet file is empty");
        }
        Ok(contents)
    }

    pub fn store_keystore(&self, address: Address, data: &[u8]) -> Result<PathBuf> {
        if data.is_empty() || data.len() as u64 > MAX_KEYSTORE_BYTES {
            bail!("encrypted wallet file is empty or exceeds the supported size limit");
        }
        self.prepare_wallet_dir()?;
        let path = self.keystore_path(address);
        atomic_write(&path, data, false).context("atomically store encrypted wallet")?;
        Ok(path)
    }

    pub(crate) fn read_transaction_journal(&self) -> Result<Option<Vec<u8>>> {
        let path = self.transaction_journal_path()?;
        match fs::symlink_metadata(&path) {
            Ok(_) => read_regular_limited(&path, MAX_TRANSACTION_JOURNAL_BYTES, true)
                .map(Some)
                .context("read private transaction journal"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).context("inspect private transaction journal"),
        }
    }

    #[cfg(test)]
    pub(crate) fn transaction_journal_path_for_test(&self) -> Result<PathBuf> {
        self.transaction_journal_path()
    }

    pub(crate) fn write_transaction_journal(&self, data: &[u8]) -> Result<()> {
        if data.is_empty() || data.len() as u64 > MAX_TRANSACTION_JOURNAL_BYTES {
            bail!("transaction journal is empty or exceeds its 8 MiB size limit");
        }
        let path = self.transaction_journal_path()?;
        atomic_write(&path, data, true).context("atomically write private transaction journal")
    }

    pub(crate) fn read_journal_anchor(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        #[cfg(test)]
        {
            #[cfg(target_os = "linux")]
            if self.native_anchor_for_test {
                validate_private_native_test_context(Some(&self.root), true)?;
                return self.read_journal_anchor_from_platform();
            }
            let account = self.journal_anchor_account()?;
            return Ok(TEST_JOURNAL_ANCHORS
                .get_or_init(Default::default)
                .lock()
                .map_err(|_| anyhow!("test journal-anchor mutex was poisoned"))?
                .get(&account)
                .map(|secret| Zeroizing::new(secret.to_vec())));
        }

        #[cfg(all(
            not(test),
            any(target_os = "linux", target_os = "macos", target_os = "windows")
        ))]
        {
            self.read_journal_anchor_from_platform()
        }

        #[cfg(all(
            not(test),
            not(any(target_os = "linux", target_os = "macos", target_os = "windows"))
        ))]
        {
            bail!("transaction signing requires a supported OS credential store")
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn read_journal_anchor_from_os_for_test(
        &self,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        #[cfg(target_os = "linux")]
        validate_private_native_test_context(Some(&self.root), false)?;
        self.read_journal_anchor_from_platform()
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn write_journal_anchor_to_os_for_test(&self, data: &[u8]) -> Result<()> {
        #[cfg(target_os = "linux")]
        validate_private_native_test_context(Some(&self.root), false)?;
        self.journal_anchor_entry()?
            .set_secret(data)
            .map_err(anyhow::Error::new)
            .context("write the transaction authorization checkpoint to the OS credential store")
    }

    #[cfg(any(
        all(test, target_os = "linux"),
        all(
            not(test),
            any(target_os = "linux", target_os = "macos", target_os = "windows")
        )
    ))]
    fn read_journal_anchor_from_platform(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let entry = self.journal_anchor_entry()?;
        match entry.get_secret() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(anyhow!(error)).context(
                "read the transaction authorization checkpoint from the OS credential store",
            ),
        }
    }

    pub(crate) fn write_journal_anchor(&self, data: &[u8]) -> Result<()> {
        #[cfg(test)]
        {
            #[cfg(target_os = "linux")]
            if self.native_anchor_for_test {
                validate_private_native_test_context(Some(&self.root), true)?;
                return self
                    .journal_anchor_entry()?
                    .set_secret(data)
                    .map_err(anyhow::Error::new)
                    .context(
                        "write the transaction authorization checkpoint to the OS credential store",
                    );
            }
            let account = self.journal_anchor_account()?;
            let failure = {
                let mut failures = TEST_JOURNAL_ANCHOR_WRITE_FAILURES
                    .get_or_init(Default::default)
                    .lock()
                    .map_err(|_| anyhow!("test journal-anchor failure mutex was poisoned"))?;
                match failures.get_mut(&account) {
                    Some(failure) if failure.successful_writes == 0 => {
                        let failure = *failure;
                        failures.remove(&account);
                        Some(failure.after_persist)
                    }
                    Some(failure) => {
                        failure.successful_writes -= 1;
                        None
                    }
                    None => None,
                }
            };
            if failure == Some(false) {
                bail!("injected OS credential-store checkpoint write failure");
            }
            TEST_JOURNAL_ANCHORS
                .get_or_init(Default::default)
                .lock()
                .map_err(|_| anyhow!("test journal-anchor mutex was poisoned"))?
                .insert(account, Zeroizing::new(data.to_vec()));
            if failure == Some(true) {
                bail!("injected failure after OS credential-store checkpoint persistence");
            }
            Ok(())
        }

        #[cfg(all(
            not(test),
            any(target_os = "linux", target_os = "macos", target_os = "windows")
        ))]
        {
            self.journal_anchor_entry()?
                .set_secret(data)
                .map_err(anyhow::Error::new)
                .context(
                    "write the transaction authorization checkpoint to the OS credential store",
                )
        }

        #[cfg(all(
            not(test),
            not(any(target_os = "linux", target_os = "macos", target_os = "windows"))
        ))]
        {
            bail!("transaction signing requires a supported OS credential store")
        }
    }

    #[cfg(test)]
    pub(crate) fn clear_journal_anchor_for_test(&self) -> Result<()> {
        let account = self.journal_anchor_account()?;
        TEST_JOURNAL_ANCHORS
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| anyhow!("test journal-anchor mutex was poisoned"))?
            .remove(&account);
        TEST_JOURNAL_ANCHOR_WRITE_FAILURES
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| anyhow!("test journal-anchor failure mutex was poisoned"))?
            .remove(&account);
        Ok(())
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn delete_native_journal_anchor_for_test(&self) -> Result<()> {
        validate_private_native_test_context(Some(&self.root), true)?;
        match self.journal_anchor_entry()?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => {
                Err(anyhow!(error)).context("delete the disposable native journal checkpoint")
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn fail_journal_anchor_write_before_for_test(
        &self,
        successful_writes: usize,
    ) -> Result<()> {
        let account = self.journal_anchor_account()?;
        TEST_JOURNAL_ANCHOR_WRITE_FAILURES
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| anyhow!("test journal-anchor failure mutex was poisoned"))?
            .insert(
                account,
                TestJournalAnchorWriteFailure {
                    successful_writes,
                    after_persist: false,
                },
            );
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn fail_journal_anchor_write_after_persist_for_test(
        &self,
        successful_writes: usize,
    ) -> Result<()> {
        let account = self.journal_anchor_account()?;
        TEST_JOURNAL_ANCHOR_WRITE_FAILURES
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| anyhow!("test journal-anchor failure mutex was poisoned"))?
            .insert(
                account,
                TestJournalAnchorWriteFailure {
                    successful_writes,
                    after_persist: true,
                },
            );
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn fail_atomic_write_for_test(
        &self,
        path: PathBuf,
        point: AtomicWriteFailPoint,
    ) -> Result<()> {
        TEST_ATOMIC_WRITE_FAILURES
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| anyhow!("test atomic-write failure mutex was poisoned"))?
            .insert(path, point);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn tamper_archive_at_for_test(&self, point: ArchiveTamperPoint) -> Result<()> {
        TEST_ARCHIVE_TAMPER_POINTS
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| anyhow!("test archive-tamper mutex was poisoned"))?
            .insert(self.root.clone(), point);
        Ok(())
    }

    fn journal_anchor_account(&self) -> Result<String> {
        self.anchor_scope
            .get_or_init(|| {
                canonical_root_identity(&self.root)
                    .map(|identity| hex::encode(Sha256::digest(identity)))
                    .map_err(|error| format!("{error:#}"))
            })
            .clone()
            .map_err(anyhow::Error::msg)
    }

    #[cfg(any(
        all(test, target_os = "linux"),
        all(
            not(test),
            any(target_os = "linux", target_os = "macos", target_os = "windows")
        )
    ))]
    fn journal_anchor_entry(&self) -> Result<keyring::Entry> {
        #[cfg(all(test, target_os = "linux"))]
        validate_private_native_test_context(Some(&self.root), false)?;
        keyring::Entry::new(
            "ai.jecta.astatine.transaction-journal",
            &self.journal_anchor_account()?,
        )
        .map_err(anyhow::Error::new)
        .context("open the OS credential-store entry for the transaction journal")
    }

    pub(crate) fn write_transaction_archive(&self, name: &str, data: &[u8]) -> Result<()> {
        if data.is_empty() || data.len() as u64 > MAX_TRANSACTION_ARCHIVE_BYTES {
            bail!("transaction archive is empty or exceeds its 8 MiB size limit");
        }
        let path = self.transaction_archive_path(name)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let existing = read_regular_limited(&path, MAX_TRANSACTION_ARCHIVE_BYTES, true)?;
                if existing != data {
                    bail!("transaction archive identifier already exists with different contents");
                }
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                atomic_write(&path, data, false)
                    .context("atomically create private transaction archive")?;
                #[cfg(test)]
                if take_archive_tamper_point(&self.root, ArchiveTamperPoint::AtomicWrite)? {
                    tamper_archive_for_test(&path)?;
                }
                let stored = read_regular_limited(&path, MAX_TRANSACTION_ARCHIVE_BYTES, true)
                    .context("read back newly written private transaction archive")?;
                if stored != data {
                    bail!("transaction archive bytes differ from the authenticated write payload");
                }
                #[cfg(test)]
                if take_archive_tamper_point(&self.root, ArchiveTamperPoint::WriteReadback)? {
                    tamper_archive_for_test(&path)?;
                }
                Ok(())
            }
            Err(error) => Err(error).context("inspect private transaction archive"),
        }
    }

    pub(crate) fn read_transaction_archive(&self, name: &str) -> Result<Vec<u8>> {
        let path = self.transaction_archive_path(name)?;
        let contents = read_regular_limited(&path, MAX_TRANSACTION_ARCHIVE_BYTES, true)
            .context("read private transaction archive")?;
        #[cfg(test)]
        if take_archive_tamper_point(&self.root, ArchiveTamperPoint::ArchiveRead)? {
            tamper_archive_for_test(&path)?;
        }
        Ok(contents)
    }

    pub(crate) fn lock_transaction_journal(&self) -> Result<File> {
        let path = self
            .transaction_journal_path()?
            .with_file_name("miner.lock");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(
                windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
            );
        }
        let file = options
            .open(&path)
            .context("open transaction journal lock")?;
        let metadata = file
            .metadata()
            .context("inspect transaction journal lock")?;
        if !metadata.is_file() {
            bail!("transaction journal lock is not a regular file");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .context("restrict transaction journal lock permissions")?;
        }
        #[cfg(windows)]
        {
            // Reject reparse points and unsafe existing lock ACLs without
            // deleting state. New lock files inherit the validated parent
            // DACL; an existing lock with a broadened DACL fails closed.
            validate_windows_file_private(&path, &file, true)
                .context("inspect transaction journal lock ACL")?;
        }
        // A just-released journal lock can transiently report WouldBlock in
        // parallel stress even when lsof shows no remaining holder fd. The
        // exact cause is not established; a short-lived inherited fd or a
        // lock-release visibility race remains possible. Retry briefly so a
        // just-released lock is not misreported as contention. A genuinely
        // held lock still fails closed after the bound.
        let mut attempts = 0_u32;
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock)
                    if attempts < JOURNAL_LOCK_RETRY_ATTEMPTS =>
                {
                    attempts += 1;
                    #[cfg(test)]
                    JOURNAL_LOCK_RETRY_TEST_HOOK.with(|hook| {
                        if let Some(hook) = hook.borrow_mut().as_mut() {
                            hook();
                        }
                    });
                    std::thread::sleep(JOURNAL_LOCK_RETRY_INTERVAL);
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(anyhow!(
                        "another astatine mining process already holds the transaction journal at {}: lock acquisition failed because the operation would block",
                        path.display()
                    ));
                }
                Err(std::fs::TryLockError::Error(error)) => {
                    return Err(anyhow::Error::new(error)).with_context(|| {
                        format!("acquire the transaction journal lock at {}", path.display())
                    });
                }
            }
        }
        Ok(file)
    }

    fn transaction_journal_path(&self) -> Result<PathBuf> {
        ensure_private_directory(&self.root)?;
        let directory = self.root.join("transactions");
        ensure_private_directory(&directory)?;
        Ok(directory.join("journal.json"))
    }

    fn transaction_archive_path(&self, name: &str) -> Result<PathBuf> {
        if !name.starts_with("archive-")
            || !name.ends_with(".json")
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        {
            bail!("transaction archive name is invalid");
        }
        ensure_private_directory(&self.root)?;
        let transaction_dir = self.root.join("transactions");
        ensure_private_directory(&transaction_dir)?;
        let directory = transaction_dir.join("archives");
        ensure_private_directory(&directory)?;
        Ok(directory.join(name))
    }
}

#[cfg(unix)]
fn canonical_root_identity(root: &Path) -> Result<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;

    let canonical = fs::canonicalize(root).context("canonicalize transaction data root")?;
    Ok(canonical.as_os_str().as_bytes().to_vec())
}

#[cfg(windows)]
fn canonical_root_identity(root: &Path) -> Result<Vec<u8>> {
    use std::os::windows::ffi::OsStrExt;

    let canonical = fs::canonicalize(root).context("canonicalize transaction data root")?;
    Ok(canonical
        .as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect())
}

#[cfg(not(any(unix, windows)))]
fn canonical_root_identity(_root: &Path) -> Result<Vec<u8>> {
    bail!("transaction signing requires a supported canonical data-root identity")
}

fn system_config_dir() -> Result<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        windows_config_dir(env::var_os("APPDATA").as_deref())
    }

    #[cfg(target_os = "macos")]
    {
        let home = env::var_os("HOME").filter(|value| !value.is_empty());
        let home =
            home.context("HOME is not set; cannot locate the user configuration directory")?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("Astatine"))
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        xdg_config_dir(
            env::var_os("XDG_CONFIG_HOME").as_deref(),
            env::var_os("HOME").as_deref(),
        )
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let home = env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .filter(|value| !value.is_empty());
        let home = home.context("home directory is not set; cannot locate configuration")?;
        Ok(PathBuf::from(home).join(".astatine"))
    }
}

#[cfg(target_os = "windows")]
fn windows_config_dir(app_data: Option<&std::ffi::OsStr>) -> Result<PathBuf> {
    let app_data = app_data
        .filter(|value| !value.is_empty())
        .context("APPDATA is not set; cannot locate the user configuration directory")?;
    let app_data = PathBuf::from(app_data);
    if !app_data.is_absolute() {
        bail!("APPDATA must be an absolute user configuration directory");
    }
    Ok(app_data.join("Astatine"))
}

#[cfg(all(unix, any(not(target_os = "macos"), test)))]
fn xdg_config_dir(
    config_home: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> Result<PathBuf> {
    if let Some(config_home) = config_home.filter(|value| !value.is_empty()) {
        let config_home = PathBuf::from(config_home);
        if config_home.is_absolute() {
            return Ok(config_home.join("astatine"));
        }
    }
    let home = home
        .filter(|value| !value.is_empty())
        .context("HOME is not set; cannot locate the user configuration directory")?;
    Ok(PathBuf::from(home).join(".config").join("astatine"))
}

pub fn conservative_thread_budget() -> usize {
    std::thread::available_parallelism()
        .map(|available| (available.get() / 2).clamp(1, 256))
        .unwrap_or(1)
}

/// Parse a finite, non-negative decimal INJ amount without floating-point rounding.
pub fn parse_inj_wei(amount: &str) -> Result<U256> {
    if amount.is_empty() || amount.starts_with(['+', '-']) || amount.trim() != amount {
        bail!("invalid decimal amount");
    }
    let mut parts = amount.split('.');
    let whole = parts.next().unwrap_or_default();
    let fractional = parts.next().unwrap_or_default();
    if parts.next().is_some()
        || whole.is_empty()
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !fractional.bytes().all(|byte| byte.is_ascii_digit())
        || fractional.len() > 18
    {
        bail!("invalid decimal amount");
    }
    let whole = U256::from_str(whole).context("whole INJ amount is out of range")?;
    let mut fractional_padded = fractional.to_owned();
    fractional_padded.extend(std::iter::repeat_n('0', 18 - fractional.len()));
    let fractional = if fractional_padded.is_empty() {
        U256::ZERO
    } else {
        U256::from_str(&fractional_padded).context("fractional INJ amount is invalid")?
    };
    whole
        .checked_mul(U256::from(WEI_PER_INJ))
        .and_then(|base| base.checked_add(fractional))
        .context("INJ amount is out of range")
}

fn parse_config_bytes(contents: Vec<u8>) -> Result<AppConfig> {
    let text = String::from_utf8(contents).context("configuration file is not valid UTF-8")?;
    let config: AppConfig = toml::from_str(&text).context("parse configuration file")?;
    config.validate()?;
    Ok(config)
}

/// Validate a private storage directory without creating or repairing it.
///
/// Human and mining commands keep using `ensure_private_directory`, which may
/// create or restrict state. The read-only JSON status path uses this function
/// so it does not explicitly create, chmod, ACL-repair, or rewrite
/// configuration state.
fn validate_private_directory_read_only(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("inspect private storage directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("sensitive storage path is not a real directory; refusing to follow it");
    }
    #[cfg(windows)]
    {
        if windows_reparse_point(&metadata) {
            bail!("sensitive storage path is a Windows reparse point; refusing to follow it");
        }
        validate_windows_directory_private(path).context("inspect private storage ACL")?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .context("open sensitive storage directory without following symlinks")?;
        let opened = directory
            .metadata()
            .context("inspect opened storage directory")?;
        if !opened.is_dir() {
            bail!("sensitive storage path changed and is no longer a directory");
        }
        if opened.permissions().mode() & 0o7777 != 0o700 {
            bail!(
                "sensitive storage directory permissions are not private; refusing non-mutating read"
            );
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = metadata;
        bail!("non-mutating private configuration validation is unavailable on this platform");
    }
    Ok(())
}

fn ensure_private_directory(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_private_directory(path).context("create private storage directory")?;
        }
        Err(error) => return Err(error).context("inspect private storage directory"),
    }
    let metadata = fs::symlink_metadata(path).context("recheck sensitive storage directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("sensitive storage path is not a real directory; refusing to follow it");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        {
            bail!("sensitive storage path is a Windows reparse point; refusing to follow it");
        }
        // Existing directories must already carry the protected owner/system
        // DACL created by `create_private_directory`. Inherited or broadened
        // ACLs are rejected fail-closed without repair or deletion so an
        // operator can remediate manually.
        validate_windows_directory_private(path).context("inspect private storage ACL")?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::fs::PermissionsExt;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .context("open sensitive storage directory without following symlinks")?;
        if !directory
            .metadata()
            .context("inspect opened storage directory")?
            .is_dir()
        {
            bail!("sensitive storage path changed and is no longer a directory");
        }
        directory
            .set_permissions(fs::Permissions::from_mode(0o700))
            .context("restrict private storage directory permissions")?;
    }
    Ok(())
}

#[cfg(unix)]
fn create_private_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700).create(path)
}

#[cfg(windows)]
fn create_private_directory(path: &Path) -> std::io::Result<()> {
    use std::{os::windows::ffi::OsStrExt, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::CreateDirectoryW,
    };

    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !windows_reparse_point(&metadata) => {
            // A pre-existing path is only accepted when its live DACL already
            // matches the protected owner/system policy. The error is mapped
            // without deletion so an unsafe directory is never auto-repaired.
            validate_windows_directory_private(path).map_err(|error| {
                std::io::Error::other(format!(
                    "existing private directory has an unsafe ACL: {error:#}"
                ))
            })?;
            return Ok(());
        }
        Ok(_) => return Err(std::io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        // The immediate parent may be a shared OS location (for example
        // `%APPDATA%` or `%TEMP%`) with an inherited ACL. Require only that it
        // is a real directory and not a reparse point; the private target
        // itself must still carry the protected owner/system DACL.
        match fs::symlink_metadata(parent) {
            Ok(metadata) if metadata.is_dir() && !windows_reparse_point(&metadata) => {}
            Ok(_) => return Err(std::io::ErrorKind::NotADirectory.into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_private_directory(parent)?;
            }
            Err(error) => return Err(error),
        }
    }

    struct LocalDescriptor(*mut core::ffi::c_void);
    impl Drop for LocalDescriptor {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    // Set the protected DACL atomically at creation; standard users cannot
    // reliably rewrite an inherited DACL after creating a directory.
    let security_sddl = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)"
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            security_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let descriptor = LocalDescriptor(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let wide_path = path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    if unsafe { CreateDirectoryW(wide_path.as_ptr(), &attributes) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            // A concurrent creator won the race. Accept only when the live
            // directory already enforces the protected owner/system DACL.
            return validate_windows_directory_private(path).map_err(|validate_error| {
                std::io::Error::other(format!(
                    "existing private directory has an unsafe ACL: {validate_error:#}"
                ))
            });
        }
        return Err(error);
    }
    validate_windows_directory_private(path).map_err(|error| {
        std::io::Error::other(format!(
            "newly created private directory failed ACL validation: {error:#}"
        ))
    })?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn create_private_directory(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)
}

#[cfg(windows)]
fn windows_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes()
        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
        != 0
}

/// Validate that a live Windows directory handle carries the protected
/// owner/system DACL created by `create_private_directory`.
///
/// The directory is opened with `FILE_FLAG_OPEN_REPARSE_POINT` so a reparse
/// point is opened itself and rejected instead of followed. The DACL is then
/// read from the open handle (not the path) so a swap between the metadata
/// check and the ACL query cannot redirect validation to another object.
#[cfg(windows)]
fn validate_windows_directory_private(path: &Path) -> Result<()> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(
            windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT
                | windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS,
        )
        .open(path)
        .context("open sensitive storage directory without following reparse points")?;
    let metadata = directory
        .metadata()
        .context("inspect opened storage directory")?;
    if !metadata.is_dir() {
        bail!("sensitive storage path changed and is no longer a directory");
    }
    if metadata.file_attributes()
        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
        != 0
    {
        bail!("sensitive storage path is a Windows reparse point; refusing to follow it");
    }
    use std::os::windows::io::AsRawHandle;
    validate_windows_handle_private_dacl(directory.as_raw_handle(), true)
        .context("validate private storage directory ACL")?;
    Ok(())
}

/// Best-effort test harness: upgrade a pre-existing isolated directory to the
/// protected owner/system DACL. Production `ensure_private_directory` still
/// validates and fails closed; this only prepares historical test bodies that
/// pass `tempfile::tempdir()` directly so they exercise the production path.
/// Never called from non-test builds.
#[cfg(all(test, windows))]
fn secure_windows_existing_test_directory(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect test directory"),
    };
    if !metadata.is_dir() || windows_reparse_point(&metadata) {
        return Ok(());
    }
    apply_windows_protected_dacl(path).context("protect test directory")
}

/// Recursively upgrade a copied isolated test tree (directories and files) to
/// the protected owner/system DACL. Used only by the data-root copy fixture;
/// production validation still runs afterwards and fails closed on any
/// remaining unsafe entry. Never called from non-test builds.
#[cfg(all(test, windows))]
pub(crate) fn secure_windows_test_tree(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("inspect copied test path")?;
    if windows_reparse_point(&metadata) {
        anyhow::bail!("copied test path is a reparse point");
    }
    if metadata.is_dir() {
        apply_windows_protected_dacl(path)
            .with_context(|| format!("protect copied test directory {}", path.display()))?;
        for entry in fs::read_dir(path).context("list copied test directory")? {
            let entry = entry.context("inspect copied test entry")?;
            secure_windows_test_tree(&entry.path())?;
        }
        Ok(())
    } else if metadata.is_file() {
        apply_windows_protected_dacl(path)
            .with_context(|| format!("protect copied test file {}", path.display()))
    } else {
        anyhow::bail!("copied test path is not a regular file or directory");
    }
}

#[cfg(all(test, windows))]
fn apply_windows_protected_dacl(path: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
                SE_FILE_OBJECT, SetNamedSecurityInfoW,
            },
            DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        },
    };
    let sddl = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)"
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated; `descriptor` is a valid out-pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("build test DACL");
    }
    struct DescriptorGuard(*mut core::ffi::c_void);
    impl Drop for DescriptorGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    let _guard = DescriptorGuard(descriptor);
    let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
    let mut present: i32 = 0;
    let mut defaulted: i32 = 0;
    // SAFETY: `descriptor` was just built from SDDL and out-pointers are valid.
    if unsafe {
        windows_sys::Win32::Security::GetSecurityDescriptorDacl(
            descriptor,
            &mut present,
            &mut dacl,
            &mut defaulted,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("extract test DACL");
    }
    if present == 0 || dacl.is_null() {
        anyhow::bail!("test DACL is missing");
    }
    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    // SAFETY: `wide` is NUL-terminated; `dacl` is owned by `descriptor` which
    // outlives the call.
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            PROTECTED_DACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32))
            .context("protect test directory");
    }
    Ok(())
}

/// Validate a live Windows file handle created with
/// `FILE_FLAG_OPEN_REPARSE_POINT`. `restrict` mirrors
/// `open_regular_file`'s contract: external imports (`false`) only reject
/// reparse points, while private state (`true`) additionally requires the
/// owner/system DACL inherited from a validated private directory.
#[cfg(windows)]
fn validate_windows_file_private(path: &Path, file: &File, restrict: bool) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::AsRawHandle;

    let metadata = file.metadata().context("inspect opened file")?;
    if metadata.file_attributes()
        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
        != 0
    {
        bail!("path is a Windows reparse point; refusing to follow it");
    }
    if restrict {
        validate_windows_handle_private_dacl(file.as_raw_handle(), false).with_context(|| {
            format!("private file has an unsafe Windows ACL: {}", path.display())
        })?;
    }
    Ok(())
}

/// Copy the current process user SID. Private state must be owned by the
/// caller; an Owner Rights ACE alone does not prove ownership when a
/// different account pre-created the object.
#[cfg(windows)]
fn windows_current_user_sid_bytes() -> Result<Vec<u8>> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetLengthSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `token` is a valid out-pointer; the process handle is owned by
    // the OS and must not be closed.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error()).context("open process token");
    }
    struct TokenGuard(HANDLE);
    impl Drop for TokenGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }
    let _guard = TokenGuard(token);
    let mut needed: u32 = 0;
    // SAFETY: `needed` is a valid out-pointer. The first call is expected to
    // fail with insufficient buffer while reporting the required size.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 1024 {
        bail!("process token user size is invalid");
    }
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: `buffer` is sized from the first call and `needed` receives the
    // written length.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("query process token user");
    }
    // SAFETY: `GetTokenInformation` with `TokenUser` initialized `buffer` as a
    // `TOKEN_USER` whose `User.Sid` remains valid for the buffer lifetime. The
    // SID bytes are copied out before the buffer is dropped.
    let sid = unsafe { (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid };
    if sid.is_null() || unsafe { windows_sys::Win32::Security::IsValidSid(sid) } == 0 {
        bail!("process token user SID is invalid");
    }
    let length = unsafe { GetLengthSid(sid) } as usize;
    if length == 0 || length > 68 {
        bail!("process token user SID length is invalid");
    }
    let bytes = unsafe { std::slice::from_raw_parts(sid as *const u8, length) }.to_vec();
    Ok(bytes)
}

#[cfg(windows)]
fn validate_windows_handle_private_dacl(
    handle: *mut core::ffi::c_void,
    is_directory: bool,
) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            ACCESS_ALLOWED_ACE, ACL_SIZE_INFORMATION, AclSizeInformation,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            CONTAINER_INHERIT_ACE, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
            GetAclInformation, GetSecurityDescriptorControl, INHERIT_ONLY_ACE, INHERITED_ACE,
            IsValidSid, NO_PROPAGATE_INHERIT_ACE, OBJECT_INHERIT_ACE, OBJECT_SECURITY_INFORMATION,
            OWNER_SECURITY_INFORMATION, SE_DACL_PRESENT, SE_DACL_PROTECTED,
            WinCreatorOwnerRightsSid, WinLocalSystemSid,
        },
        Storage::FileSystem::FILE_ALL_ACCESS,
    };

    let security_info: OBJECT_SECURITY_INFORMATION =
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut owner: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
    let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: All out-pointers are valid for writes. `GetSecurityInfo`
    // allocates `descriptor`; it is freed with `LocalFree` before returning.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            security_info,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32))
            .context("query Windows object security");
    }
    struct DescriptorGuard(*mut core::ffi::c_void);
    impl Drop for DescriptorGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    let _guard = DescriptorGuard(descriptor);
    if descriptor.is_null() || owner.is_null() || dacl.is_null() {
        bail!("Windows object security descriptor is incomplete");
    }
    // SAFETY: `owner` and `dacl` are owned by `descriptor` and remain valid
    // until the guard frees the descriptor at scope exit.
    if unsafe { IsValidSid(owner) } == 0 {
        bail!("Windows object owner SID is invalid");
    }
    // Bind the object owner to the calling user. An Owner Rights ACE alone
    // does not prove the caller owns a pre-created object, so a directory or
    // file owned by a different account must fail closed even when its ACE
    // set looks like owner plus SYSTEM.
    let current_user = windows_current_user_sid_bytes().context("resolve process owner")?;
    let current_user_sid = current_user.as_ptr() as *mut core::ffi::c_void;
    // SAFETY: `current_user` owns the copied SID bytes for this scope and
    // `owner` is valid while `descriptor` is alive.
    if unsafe { EqualSid(owner, current_user_sid) } == 0 {
        bail!("Windows object is not owned by the current user; refusing untrusted state");
    }
    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(std::io::Error::last_os_error())
            .context("inspect Windows security descriptor control");
    }
    if (control & SE_DACL_PRESENT) == 0 {
        bail!("Windows object has no DACL; refusing broadly accessible state");
    }
    if is_directory && (control & SE_DACL_PROTECTED) == 0 {
        bail!("Windows directory DACL is not protected from parent inheritance");
    }

    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    if unsafe {
        GetAclInformation(
            dacl,
            &mut info as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("inspect Windows DACL");
    }
    if info.AceCount != 2 {
        bail!("Windows object DACL must grant access to exactly owner and SYSTEM");
    }

    let mut system_buffer = [0u8; 68];
    let mut system_len: u32 = system_buffer.len() as u32;
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            std::ptr::null_mut(),
            system_buffer.as_mut_ptr() as *mut core::ffi::c_void,
            &mut system_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("resolve Windows SYSTEM SID");
    }
    let system_sid = system_buffer.as_ptr() as *mut core::ffi::c_void;
    // The creation SDDL uses `OW` (Owner Rights, S-1-3-4). The ACE stores the
    // Owner Rights SID literally, not the current user SID, so validation must
    // accept Owner Rights as the owner-equivalent principal alongside an
    // explicit owner SID for backward compatibility.
    let mut owner_rights_buffer = [0u8; 68];
    let mut owner_rights_len: u32 = owner_rights_buffer.len() as u32;
    if unsafe {
        CreateWellKnownSid(
            WinCreatorOwnerRightsSid,
            std::ptr::null_mut(),
            owner_rights_buffer.as_mut_ptr() as *mut core::ffi::c_void,
            &mut owner_rights_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("resolve Windows Owner Rights SID");
    }
    let owner_rights_sid = owner_rights_buffer.as_ptr() as *mut core::ffi::c_void;

    let mut owner_seen = false;
    let mut system_seen = false;
    for index in 0..info.AceCount {
        let mut ace_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        if unsafe { GetAce(dacl, index, &mut ace_ptr) } == 0 {
            return Err(std::io::Error::last_os_error()).context("inspect Windows DACL entry");
        }
        if ace_ptr.is_null() {
            bail!("Windows DACL entry is missing");
        }
        // SAFETY: `GetAce` returned a valid ACE pointer owned by `descriptor`.
        let ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
        if u32::from(ace.Header.AceType)
            != windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE
        {
            bail!("Windows object DACL must contain only allow entries");
        }
        if ace.Mask != FILE_ALL_ACCESS {
            bail!("Windows object DACL must grant full control to owner and SYSTEM only");
        }
        let flags = u32::from(ace.Header.AceFlags);
        // An inherit-only ACE grants nothing to the object itself. Accepting
        // it would treat an effectively inaccessible directory or file as
        // private, so reject it for both files and directories.
        if (flags & INHERIT_ONLY_ACE) != 0 {
            bail!("Windows object DACL must grant effective access, not inherit-only");
        }
        if is_directory {
            if (flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE))
                != (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
            {
                bail!("Windows directory DACL must propagate to children");
            }
            // Protected private directories must not carry inherited ACEs.
            // An inherited marker here means protection failed or the object
            // was adopted from a parent-controlled DACL.
            if (flags & INHERITED_ACE) != 0 {
                bail!("Windows directory DACL must not contain inherited entries");
            }
            // No-propagate would stop the owner/system ACEs from reaching
            // grandchildren. Nested private state is recreated with an
            // explicit protected DACL, but enforcing exact OICI keeps the
            // policy identical to the creation SDDL.
            if (flags & NO_PROPAGATE_INHERIT_ACE) != 0 {
                bail!("Windows directory DACL must propagate without limit");
            }
        }
        // SAFETY: `SidStart` is the first DWORD of the ACE's SID; the SID
        // remains valid while `descriptor` is alive.
        let sid = &ace.SidStart as *const u32 as *mut core::ffi::c_void;
        if unsafe { IsValidSid(sid) } == 0 {
            bail!("Windows DACL entry SID is invalid");
        }
        // SAFETY: all SIDs are valid while `descriptor`, `system_buffer`, and
        // `owner_rights_buffer` are alive.
        let is_owner =
            unsafe { EqualSid(sid, owner) } != 0 || unsafe { EqualSid(sid, owner_rights_sid) } != 0;
        let is_system = unsafe { EqualSid(sid, system_sid) } != 0;
        if !is_owner && !is_system {
            bail!("Windows object DACL grants access beyond owner and SYSTEM");
        }
        owner_seen |= is_owner;
        system_seen |= is_system;
    }
    if !(owner_seen && system_seen) {
        bail!("Windows object DACL must grant access to both owner and SYSTEM");
    }
    Ok(())
}

/// Read a regular file through a no-follow handle and enforce a hard size limit.
pub(crate) fn read_regular_limited(
    path: &Path,
    maximum: u64,
    restrict_windows_permissions: bool,
) -> Result<Vec<u8>> {
    let file = open_regular_file(path, restrict_windows_permissions)?;
    let metadata = file.metadata().context("inspect opened file")?;
    if metadata.len() > maximum {
        bail!("file exceeds the supported size limit");
    }
    let mut contents = Vec::with_capacity(metadata.len() as usize);
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut contents)
        .context("read opened file")?;
    if contents.len() as u64 > maximum {
        bail!("file exceeds the supported size limit");
    }
    Ok(contents)
}

fn open_regular_file(path: &Path, _restrict_windows_permissions: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        };
        options
            .access_mode(FILE_GENERIC_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options
        .open(path)
        .context("open regular file without following links")?;
    let metadata = file.metadata().context("inspect opened file")?;
    if !metadata.is_file() {
        bail!("path is not a regular file; refusing to follow it");
    }
    #[cfg(windows)]
    {
        validate_windows_file_private(path, &file, _restrict_windows_permissions)?;
    }
    Ok(file)
}

fn atomic_write(path: &Path, data: &[u8], replace: bool) -> Result<()> {
    let parent = path
        .parent()
        .context("destination has no parent directory")?;
    ensure_private_directory(parent)?;
    let mut temporary = NamedTempFile::new_in(parent).context("create private temporary file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .context("restrict temporary file permissions")?;
    }
    #[cfg(test)]
    fail_atomic_write_if_requested(path, AtomicWriteFailPoint::BeforeWrite)?;
    temporary.write_all(data).context("write staged file")?;
    #[cfg(test)]
    fail_atomic_write_if_requested(path, AtomicWriteFailPoint::BeforeFileSync)?;
    temporary
        .as_file()
        .sync_all()
        .context("flush staged file")?;
    #[cfg(test)]
    fail_atomic_write_if_requested(path, AtomicWriteFailPoint::BeforeRename)?;
    #[cfg(all(test, unix))]
    if let Some(ready) = TEST_ATOMIC_WRITE_PAUSE
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| anyhow!("test atomic-write pause mutex was poisoned"))?
        .remove(path)
    {
        fs::write(ready, b"staged file synced; rename not started")?;
        loop {
            std::thread::park();
        }
    }
    if replace {
        #[cfg(windows)]
        {
            // Reject an unsafe existing target before any replacement. Without
            // this pre-check the rename below would overwrite a broadened or
            // reparse destination and then fail closed, violating the
            // no-overwrite guarantee for untrusted state. The temporary is
            // dropped (deleted) on early return; persisted state is untouched.
            if fs::symlink_metadata(path).is_ok() {
                open_regular_file(path, true).context("refuse to replace unsafe private file")?;
            }
        }
        persist_replace(temporary, path)?;
    } else {
        persist_create(temporary, path)?;
    }
    #[cfg(windows)]
    {
        // Fail closed when the persisted file does not inherit the validated
        // private DACL. The file is left in place for manual remediation;
        // Phase 1 never deletes or overwrites state to repair ACLs.
        open_regular_file(path, true).context("validate persisted private file ACL")?;
    }
    #[cfg(test)]
    fail_atomic_write_if_requested(path, AtomicWriteFailPoint::AfterRename)?;
    #[cfg(test)]
    fail_atomic_write_if_requested(path, AtomicWriteFailPoint::BeforeDirectorySync)?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("flush containing directory")?;
    #[cfg(test)]
    fail_atomic_write_if_requested(path, AtomicWriteFailPoint::AfterDirectorySync)?;
    Ok(())
}

#[cfg(test)]
fn fail_atomic_write_if_requested(path: &Path, point: AtomicWriteFailPoint) -> Result<()> {
    let mut failures = TEST_ATOMIC_WRITE_FAILURES
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| anyhow!("test atomic-write failure mutex was poisoned"))?;
    if failures.get(path) == Some(&point) {
        failures.remove(path);
        bail!("injected atomic-write failure at {point:?}");
    }
    Ok(())
}

#[cfg(test)]
fn take_archive_tamper_point(root: &Path, expected: ArchiveTamperPoint) -> Result<bool> {
    let mut points = TEST_ARCHIVE_TAMPER_POINTS
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| anyhow!("test archive-tamper mutex was poisoned"))?;
    if points.get(root) == Some(&expected) {
        points.remove(root);
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
fn tamper_archive_for_test(path: &Path) -> Result<()> {
    let mut contents = fs::read(path).context("read archive for injected test tampering")?;
    let first = contents
        .first_mut()
        .context("archive test fixture unexpectedly has no bytes")?;
    *first ^= 1;
    fs::write(path, contents).context("write injected archive test tampering")
}

fn persist_replace(file: NamedTempFile, path: &Path) -> Result<()> {
    file.persist(path)
        .map(|_| ())
        .map_err(|error| persist_error(error, "replace destination"))
}

fn persist_create(file: NamedTempFile, path: &Path) -> Result<()> {
    file.persist_noclobber(path)
        .map(|_| ())
        .map_err(|error| persist_error(error, "create destination"))
}

fn persist_error(error: PersistError, operation: &str) -> anyhow::Error {
    anyhow::Error::new(error.error).context(format!("cannot {operation} atomically"))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::read_regular_limited;
    #[cfg(windows)]
    use super::windows_config_dir;
    #[cfg(unix)]
    use super::xdg_config_dir;
    use super::{
        AppConfig, CONFIG_FILE, ConfigProvenance, ConfigStore, parse_inj_wei, validate_rpc_url,
    };
    use crate::cli::Network;
    use alloy_primitives::U256;
    use std::{ffi::OsStr, fs, path::PathBuf};

    #[cfg(unix)]
    struct JournalLockRetryHookGuard;

    #[cfg(unix)]
    impl Drop for JournalLockRetryHookGuard {
        fn drop(&mut self) {
            super::JOURNAL_LOCK_RETRY_TEST_HOOK.with(|hook| {
                hook.borrow_mut().take();
            });
        }
    }

    #[cfg(unix)]
    fn install_journal_lock_retry_hook(hook: impl FnMut() + 'static) -> JournalLockRetryHookGuard {
        super::JOURNAL_LOCK_RETRY_TEST_HOOK.with(|slot| {
            assert!(
                slot.borrow_mut().replace(Box::new(hook)).is_none(),
                "journal lock retry hooks cannot be nested"
            );
        });
        JournalLockRetryHookGuard
    }

    fn child_test_evidence(child: &std::process::Output) -> Result<(), String> {
        let stdout = String::from_utf8_lossy(&child.stdout);
        let stderr = String::from_utf8_lossy(&child.stderr);
        if !child.status.success() {
            return Err(format!(
                "child process failed with {}\nstdout: {stdout}\nstderr: {stderr}",
                child.status
            ));
        }
        if !stdout.contains("running 1 test") {
            return Err(format!(
                "child did not execute exactly one test\nstdout: {stdout}\nstderr: {stderr}"
            ));
        }
        if !stdout.contains("1 passed") {
            return Err(format!(
                "child did not report one passed test\nstdout: {stdout}\nstderr: {stderr}"
            ));
        }
        Ok(())
    }

    fn assert_child_executed_one_test(child: &std::process::Output, context: &str) {
        if let Err(details) = child_test_evidence(child) {
            panic!("{context}: {details}");
        }
    }

    #[cfg(unix)]
    fn run_child_with_timeout(
        mut command: std::process::Command,
        timeout: std::time::Duration,
        context: &str,
    ) -> std::process::Output {
        command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = command.spawn().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let output = child.wait_with_output().unwrap();
                panic!(
                    "{context} did not finish within {timeout:?}; stdout={:?} stderr={:?}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        child.wait_with_output().unwrap()
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn guard_child_output(
        test_name: &str,
        root_env: &str,
        root: &std::path::Path,
        marker: Option<&str>,
        mode: Option<&str>,
    ) -> std::process::Output {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--ignored", "--exact", test_name, "--nocapture"])
            .env(root_env, root)
            .env("HOME", root)
            .env("XDG_CONFIG_HOME", root)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/definitely-unavailable-astatine-test-bus",
            );
        match marker {
            Some(value) => {
                command.env(DISPOSABLE_CREDENTIAL_STORE_ENV, value);
            }
            None => {
                command.env_remove(DISPOSABLE_CREDENTIAL_STORE_ENV);
            }
        }
        match mode {
            Some(value) => {
                command.env("ASTATINE_QUALIFICATION_MODE", value);
            }
            None => {
                command.env_remove("ASTATINE_QUALIFICATION_MODE");
            }
        }
        command.output().unwrap()
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn assert_guard_failure(child: &std::process::Output, expected: &str, context: &str) {
        assert!(
            !child.status.success(),
            "{context}: child unexpectedly succeeded; stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(
            stderr.contains(expected),
            "{context}: missing guard message {expected:?}; stderr={stderr:?}"
        );
    }

    #[cfg(target_os = "linux")]
    fn gdbus_output(arguments: &[&str]) -> String {
        let output = std::process::Command::new("timeout")
            .args(["--signal=TERM", "--kill-after=1s", "3s", "gdbus"])
            .args(arguments)
            .output()
            .expect("Linux qualification requires timeout and gdbus");
        assert!(
            output.status.success(),
            "gdbus failed or exceeded its 3-second bound: {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    #[cfg(target_os = "linux")]
    fn secret_service_has_owner() -> bool {
        gdbus_output(&[
            "call",
            "--session",
            "--dest",
            "org.freedesktop.DBus",
            "--object-path",
            "/org/freedesktop/DBus",
            "--method",
            "org.freedesktop.DBus.NameHasOwner",
            "org.freedesktop.secrets",
        ])
        .trim()
            == "(true,)"
    }

    #[cfg(target_os = "linux")]
    fn default_secret_service_alias_path() -> Option<String> {
        let alias = gdbus_output(&[
            "call",
            "--session",
            "--dest",
            "org.freedesktop.secrets",
            "--object-path",
            "/org/freedesktop/secrets",
            "--method",
            "org.freedesktop.Secret.Service.ReadAlias",
            "default",
        ]);
        alias
            .split("objectpath '")
            .nth(1)
            .and_then(|value| value.split('\'').next())
            .map(str::to_owned)
    }

    #[cfg(target_os = "linux")]
    fn assert_no_default_secret_service_state() {
        super::validate_private_native_test_context(None, false).expect(
            "no-default Secret Service probes require the verified private qualification session",
        );
        assert!(
            secret_service_has_owner(),
            "no-default mode requires an owned Secret Service immediately around native store access"
        );
        assert_eq!(
            default_secret_service_alias_path().as_deref(),
            Some("/"),
            "no-default mode requires ReadAlias default to return / immediately around native store access"
        );
    }

    #[cfg(target_os = "linux")]
    fn assert_ambient_secret_service_qualification_state() {
        let mode = ambient_secret_service_qualification_mode();
        match mode.as_str() {
            "locked" => {
                assert!(
                    secret_service_has_owner(),
                    "locked mode requires an owned Secret Service"
                );
                let path = default_secret_service_alias_path()
                    .filter(|value| !value.is_empty())
                    .expect("locked mode requires a default Secret Service collection");
                let locked = gdbus_output(&[
                    "call",
                    "--session",
                    "--dest",
                    "org.freedesktop.secrets",
                    "--object-path",
                    &path,
                    "--method",
                    "org.freedesktop.DBus.Properties.Get",
                    "org.freedesktop.Secret.Collection",
                    "Locked",
                ]);
                assert!(
                    locked.contains("true"),
                    "locked mode requires the default collection to report Locked=true: {locked:?}"
                );
            }
            "no-default" => assert_no_default_secret_service_state(),
            "missing" => {
                assert!(
                    !secret_service_has_owner(),
                    "missing mode must not have an owned Secret Service"
                );
            }
            other => panic!("unsupported ambient Secret Service mode: {other}"),
        }
    }

    fn require_native_credential_store(value: Option<&OsStr>) -> bool {
        value.is_some_and(|value| !value.is_empty())
    }

    #[cfg(unix)]
    #[test]
    fn private_dbus_address_parser_accepts_only_the_qualification_socket() {
        let bus_dir = PathBuf::from("/private/session bus");
        let address = format!(
            "unix:path=/private/session%20bus/dbus-test,guid={}",
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            super::private_dbus_socket_path(&address, &bus_dir).unwrap(),
            bus_dir.join("dbus-test")
        );

        for address in [
            "tcp:host=localhost,port=1234,guid=0123456789abcdef0123456789abcdef",
            "unix:path=/tmp/not-private,guid=0123456789abcdef0123456789abcdef",
            "unix:path=/private/session%2F..%2Fbus/dbus-test,guid=0123456789abcdef0123456789abcdef",
            "unix:path=/private/session%Q0bus/dbus-test,guid=0123456789abcdef0123456789abcdef",
            "unix:path=/private/session%20bus/dbus-test",
            "unix:path=/private/session%20bus/dbus-test,guid=0123456789abcdef0123456789abcdef;unix:path=/private/session%20bus/other,guid=0123456789abcdef0123456789abcdef",
        ] {
            assert!(
                super::private_dbus_socket_path(address, &bus_dir).is_err(),
                "accepted non-private D-Bus address {address:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_persistence_parent_requires_provider_mode_before_store_access() {
        let root = tempfile::tempdir().unwrap();
        let child = guard_child_output(
            "config::tests::native_journal_anchor_persists_across_processes_and_is_root_scoped",
            NATIVE_ANCHOR_CHILD_ROOT_ENV,
            root.path(),
            Some("1"),
            Some("missing"),
        );
        assert_guard_failure(
            &child,
            "require ASTATINE_QUALIFICATION_MODE=provider",
            "native persistence parent in missing mode",
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn native_anchor_child_requires_exact_marker_and_provider_mode_before_store_access() {
        let root = tempfile::tempdir().unwrap();
        let marker_zero = guard_child_output(
            "config::tests::native_anchor_child_reads_secret",
            NATIVE_ANCHOR_CHILD_ROOT_ENV,
            root.path(),
            Some("0"),
            Some("provider"),
        );
        assert_guard_failure(
            &marker_zero,
            "without ASTATINE_DISPOSABLE_CREDENTIAL_STORE=1",
            "native child with marker 0",
        );
        let wrong_mode = guard_child_output(
            "config::tests::native_anchor_child_reads_secret",
            NATIVE_ANCHOR_CHILD_ROOT_ENV,
            root.path(),
            Some("1"),
            Some("missing"),
        );
        assert_guard_failure(
            &wrong_mode,
            "require ASTATINE_QUALIFICATION_MODE=provider",
            "native child in missing mode",
        );
    }

    #[test]
    fn native_store_requirement_is_presence_of_a_nonempty_value() {
        assert!(!require_native_credential_store(None));
        assert!(!require_native_credential_store(Some(OsStr::new(""))));
        assert!(require_native_credential_store(Some(OsStr::new("1"))));
        assert!(require_native_credential_store(Some(OsStr::new("0"))));
        assert!(require_native_credential_store(Some(OsStr::new("true"))));
    }

    #[test]
    fn child_test_evidence_rejects_a_zero_test_exit() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "config::tests::definitely_not_a_real_test_name"])
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "the test harness must exit zero when it runs zero tests"
        );
        let error = child_test_evidence(&child)
            .expect_err("a zero-test child must not satisfy the evidence guard");
        assert!(
            error.contains("did not execute exactly one test"),
            "unexpected evidence error: {error}"
        );
    }

    #[test]
    fn child_test_evidence_accepts_a_single_test_run() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "config::tests::decimal_inj_conversion_is_exact"])
            .output()
            .unwrap();
        assert_child_executed_one_test(&child, "single-test evidence");
    }

    #[test]
    #[ignore = "child-harness smoke test; does not access a credential store"]
    fn ignored_child_harness_smoke() {
        if std::env::var_os("ASTATINE_IGNORED_CHILD_HARNESS_SMOKE").is_some() {
            eprintln!("ignored-child-harness-smoke-ran");
        }
    }

    #[test]
    fn ignored_child_harness_smoke_runs_with_ignored_flag_without_keyring_access() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "config::tests::ignored_child_harness_smoke",
                "--nocapture",
            ])
            .env("ASTATINE_IGNORED_CHILD_HARNESS_SMOKE", "1")
            .output()
            .unwrap();
        assert_child_executed_one_test(&child, "ignored child-harness smoke");
        assert!(
            String::from_utf8_lossy(&child.stderr).contains("ignored-child-harness-smoke-ran"),
            "the ignored child harness must execute the test body, not zero tests: {}",
            String::from_utf8_lossy(&child.stderr)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn native_anchor_child_probe_fails_closed_without_parent_environment() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "config::tests::native_anchor_child_reads_secret",
            ])
            .env_remove(NATIVE_ANCHOR_CHILD_ROOT_ENV)
            .output()
            .unwrap();
        assert!(
            !child.status.success(),
            "the native anchor child probe must not silently pass without its parent environment"
        );
        let stdout = String::from_utf8_lossy(&child.stdout);
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(
            stdout.contains("requires ASTATINE_NATIVE_ANCHOR_CHILD_ROOT"),
            "unexpected child probe output: stdout={stdout:?} stderr={stderr:?}"
        );
    }

    #[test]
    fn decimal_inj_conversion_is_exact() {
        assert_eq!(
            parse_inj_wei("0.1").unwrap(),
            U256::from(100_000_000_000_000_000u128)
        );
        assert_eq!(
            parse_inj_wei("2").unwrap(),
            U256::from(2_000_000_000_000_000_000u128)
        );
        assert_eq!(
            parse_inj_wei("0.000000000000000001").unwrap(),
            U256::from(1)
        );
        assert!(parse_inj_wei("0.0000000000000000001").is_err());
        assert!(parse_inj_wei("1e-3").is_err());
    }

    #[test]
    fn confirmation_threshold_defaults_and_is_bounded() {
        let config = AppConfig::default();
        assert_eq!(config.transaction_confirmations, 2);
        assert_eq!(config.schema_version, 2);
        assert_eq!(config.per_session_spending_limit_inj, "1");
        assert!(config.per_run_sessions_enabled());
        assert!(config.validate().is_ok());
        let invalid = AppConfig {
            transaction_confirmations: 13,
            ..config
        };
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn legacy_config_and_network_scoped_rpc_overrides_are_backward_compatible() {
        let legacy: AppConfig = toml::from_str(
            r#"
schema_version = 1
network = "testnet"
wallet_address = "0x0000000000000000000000000000000000000001"
cpu_threads = 2
minimum_reserve_inj = "0.1"
per_session_spending_limit_inj = "0"
transaction_confirmations = 2
"#,
        )
        .unwrap();
        assert!(!legacy.per_run_sessions_enabled());
        assert_eq!(legacy.rpc_override(Network::Testnet), None);
        assert_eq!(legacy.rpc_override(Network::Mainnet), None);

        let temporary = tempfile::tempdir().unwrap();
        let store = ConfigStore::at_root(temporary.path().join("config"));
        let mut config = AppConfig::default();
        config.set_rpc_override(
            Network::Testnet,
            Some("https://rpc.test.example/v1/private-token?key=secret".to_owned()),
        );
        store.save(&config).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(
            loaded.rpc_override(Network::Testnet),
            Some("https://rpc.test.example/v1/private-token?key=secret")
        );
        assert_eq!(loaded.rpc_override(Network::Mainnet), None);
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_preserves_private_directory_and_bytes() {
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("config");
        let store = ConfigStore::at_root(root.clone());
        let config = AppConfig {
            network: Network::Testnet,
            ..AppConfig::default()
        };
        store.save(&config).unwrap();
        let mode_before = fs::metadata(&root).unwrap().permissions().mode() & 0o7777;
        let bytes_before = fs::read(root.join(CONFIG_FILE)).unwrap();

        let read_only = store.load_read_only().unwrap();
        assert_eq!(read_only.config, config);
        assert_eq!(read_only.provenance, ConfigProvenance::LocalConfiguration);
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
            mode_before
        );
        assert_eq!(fs::read(root.join(CONFIG_FILE)).unwrap(), bytes_before);
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_refuses_non_private_directory_modes_without_repair() {
        use std::os::unix::fs::PermissionsExt;

        for mode in [0o755, 0o770, 0o600, 0o1700] {
            let temporary = tempfile::tempdir().unwrap();
            let root = temporary.path().join("config");
            let store = ConfigStore::at_root(root.clone());
            store.save(&AppConfig::default()).unwrap();
            let bytes_before = fs::read(root.join(CONFIG_FILE)).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(mode)).unwrap();

            let result = store.load_read_only();
            assert!(
                result.is_err(),
                "mode {mode:#o} must fail closed without repair"
            );
            assert_eq!(
                fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
                mode
            );
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(fs::read(root.join(CONFIG_FILE)).unwrap(), bytes_before);
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_retains_config_validation() {
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("config");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            root.join(CONFIG_FILE),
            b"schema_version = 2\nnetwork = \"testnet\"\ncpu_threads = 0\nminimum_reserve_inj = \"0.1\"\nper_session_spending_limit_inj = \"1\"\ntransaction_confirmations = 12\n",
        )
        .unwrap();

        assert!(
            ConfigStore::at_root(root.clone()).load_read_only().is_err(),
            "configuration validation must remain active"
        );
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
            0o700
        );
    }

    #[test]
    fn legacy_config_load_missing_config_still_defaults_without_creating_root() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("absent-config");
        let store = ConfigStore::at_root(root.clone());

        assert_eq!(store.load().unwrap(), AppConfig::default());
        assert!(!root.exists(), "legacy load must not create an absent root");
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_does_not_create_an_absent_root() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("absent-config");
        let store = ConfigStore::at_root(root.clone());

        let read_only = store.load_read_only().unwrap();
        assert_eq!(read_only.config, AppConfig::default());
        assert_eq!(read_only.provenance, ConfigProvenance::DefaultConfiguration);
        assert!(!root.exists(), "read-only load must not create the root");
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_defaults_for_private_root_with_absent_config() {
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("config");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let store = ConfigStore::at_root(root.clone());

        let read_only = store.load_read_only().unwrap();
        assert_eq!(read_only.config, AppConfig::default());
        assert_eq!(read_only.provenance, ConfigProvenance::DefaultConfiguration);
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert!(!root.join(CONFIG_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_rejects_unsafe_root_with_absent_config_without_repair() {
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("config");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let store = ConfigStore::at_root(root.clone());

        assert!(store.load_read_only().is_err());
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
            0o755
        );
        assert!(!root.join(CONFIG_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_rejects_non_directory_root_without_repair() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("config");
        fs::write(&root, b"not a directory").unwrap();
        let bytes_before = fs::read(&root).unwrap();

        assert!(ConfigStore::at_root(root.clone()).load_read_only().is_err());
        assert!(root.is_file());
        assert_eq!(fs::read(&root).unwrap(), bytes_before);
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_rejects_live_symlink_root_without_config() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temporary = tempfile::tempdir().unwrap();
        let real = temporary.path().join("real-config");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = temporary.path().join("linked-config");
        symlink(&real, &link).unwrap();

        assert!(ConfigStore::at_root(link.clone()).load_read_only().is_err());
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::metadata(&real).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert!(!real.join(CONFIG_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_rejects_dangling_symlink_root_without_config() {
        use std::os::unix::fs::symlink;

        let temporary = tempfile::tempdir().unwrap();
        let target = temporary.path().join("missing-config");
        let link = temporary.path().join("dangling-config");
        symlink(&target, &link).unwrap();

        assert!(ConfigStore::at_root(link.clone()).load_read_only().is_err());
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!target.exists());
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_rejects_symlinked_root_without_following() {
        use std::os::unix::fs::symlink;

        let temporary = tempfile::tempdir().unwrap();
        let real = temporary.path().join("real-config");
        let real_store = ConfigStore::at_root(real.clone());
        real_store.save(&AppConfig::default()).unwrap();
        assert_eq!(
            real_store.load_read_only().unwrap().config,
            AppConfig::default()
        );
        let link = temporary.path().join("linked-config");
        symlink(&real, &link).unwrap();
        let bytes_before = fs::read(real.join(CONFIG_FILE)).unwrap();

        let error = ConfigStore::at_root(link.clone())
            .load_read_only()
            .expect_err("a symlinked storage root must be rejected");
        assert!(
            format!("{error:#}").contains("not a real directory"),
            "unexpected symlink rejection: {error:#}"
        );
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(real.join(CONFIG_FILE)).unwrap(), bytes_before);
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_rejects_symlinked_config_without_writing_target() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temporary = tempfile::tempdir().unwrap();
        let config = AppConfig {
            network: Network::Testnet,
            ..AppConfig::default()
        };
        let source = temporary.path().join("source-config");
        let source_store = ConfigStore::at_root(source.clone());
        source_store.save(&config).unwrap();
        let valid_bytes = fs::read(source.join(CONFIG_FILE)).unwrap();

        let control = temporary.path().join("control-config");
        fs::create_dir(&control).unwrap();
        fs::set_permissions(&control, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(control.join(CONFIG_FILE), &valid_bytes).unwrap();
        assert_eq!(
            ConfigStore::at_root(control)
                .load_read_only()
                .unwrap()
                .config,
            config,
            "the full valid config must succeed without a symlink"
        );

        let root = temporary.path().join("config");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let external = temporary.path().join("external.toml");
        fs::write(&external, &valid_bytes).unwrap();
        symlink(&external, root.join(CONFIG_FILE)).unwrap();
        let bytes_before = fs::read(&external).unwrap();

        let error = ConfigStore::at_root(root.clone())
            .load_read_only()
            .expect_err("a symlinked config file must be rejected");
        assert!(
            !format!("{error:#}").is_empty(),
            "symlinked config rejection must not be empty"
        );
        assert_eq!(
            fs::read(&external).unwrap(),
            bytes_before,
            "read-only load must not alter the symlink target"
        );
        assert!(
            fs::symlink_metadata(root.join(CONFIG_FILE))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_enforces_file_size_limit_without_repair() {
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("config");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join(CONFIG_FILE);
        fs::write(&path, vec![b'x'; 16 * 1024 + 1]).unwrap();
        let bytes_before = fs::read(&path).unwrap();

        assert!(ConfigStore::at_root(root.clone()).load_read_only().is_err());
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(fs::read(&path).unwrap(), bytes_before);
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_rejects_invalid_config_without_repair() {
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("config");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(root.join(CONFIG_FILE), b"schema_version = nope\n").unwrap();

        assert!(ConfigStore::at_root(root.clone()).load_read_only().is_err());
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_only_config_load_rejects_unavailable_directory_without_repair() {
        use std::os::unix::fs::PermissionsExt;

        struct RestoreMode(PathBuf);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            }
        }

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("config");
        let store = ConfigStore::at_root(root.clone());
        store.save(&AppConfig::default()).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o000)).unwrap();
        let _restore = RestoreMode(root.clone());

        assert!(store.load_read_only().is_err());
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
            0o000
        );
    }

    #[cfg(unix)]
    #[test]
    fn legacy_config_load_still_restricts_existing_directory() {
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("config");
        let store = ConfigStore::at_root(root.clone());
        let config = AppConfig {
            network: Network::Testnet,
            ..AppConfig::default()
        };
        store.save(&config).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(store.load().unwrap(), config);
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
            0o700
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_read_only_config_load_rejects_unsafe_acl_without_repair() {
        use std::os::windows::fs::MetadataExt;

        let temporary = tempfile::tempdir().unwrap();
        let config = AppConfig {
            network: Network::Testnet,
            ..AppConfig::default()
        };
        let control = temporary.path().join("control-private-root");
        let control_store = ConfigStore::at_root(control.clone());
        control_store.save(&config).unwrap();
        let valid_bytes = fs::read(control.join(CONFIG_FILE)).unwrap();
        assert_eq!(
            control_store.load_read_only().unwrap().config,
            config,
            "the valid config must succeed through a protected control root"
        );

        let root = temporary.path().join("insecure-read-only-root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join(CONFIG_FILE), &valid_bytes).unwrap();
        let attributes_before = fs::metadata(&root).unwrap().file_attributes();
        let bytes_before = fs::read(root.join(CONFIG_FILE)).unwrap();
        let store = ConfigStore::at_raw_root(root.clone());

        let error = store
            .load_read_only()
            .expect_err("an unsafe directory ACL must fail closed");
        let error_chain = format!("{error:#}");
        assert!(
            error_chain.contains("inspect private storage ACL"),
            "directory ACL validation context must be present: {error_chain}"
        );
        assert!(
            super::validate_windows_directory_private(&root).is_err(),
            "read-only load must not repair an unsafe ACL"
        );
        assert_eq!(
            fs::metadata(&root).unwrap().file_attributes(),
            attributes_before
        );
        assert_eq!(fs::read(root.join(CONFIG_FILE)).unwrap(), bytes_before);
        assert!(root.is_dir());
    }

    #[cfg(windows)]
    #[test]
    fn windows_read_only_config_load_rejects_reparse_root_without_repair() {
        use std::process::Command;

        let temporary = tempfile::tempdir().unwrap();
        let config = AppConfig {
            network: Network::Testnet,
            ..AppConfig::default()
        };
        let target = temporary.path().join("target");
        let target_store = ConfigStore::at_root(target.clone());
        target_store.save(&config).unwrap();
        assert_eq!(
            target_store.load_read_only().unwrap().config,
            config,
            "the valid config must succeed through the real target"
        );
        let bytes_before = fs::read(target.join(CONFIG_FILE)).unwrap();
        let junction = temporary.path().join("read-only-root-junction");
        let result = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "could not create test junction: {}",
            String::from_utf8_lossy(&result.stderr)
        );

        let error = ConfigStore::at_raw_root(junction.clone())
            .load_read_only()
            .expect_err("a reparse-point root must fail closed");
        let error_chain = format!("{error:#}");
        assert!(
            error_chain.contains("sensitive storage path is a Windows reparse point"),
            "root reparse rejection context must be present: {error_chain}"
        );
        assert!(
            !error_chain.contains("inspect private storage ACL"),
            "the reparse root must fail before later ACL validation: {error_chain}"
        );
        assert!(junction.is_dir());
        assert_eq!(fs::read(target.join(CONFIG_FILE)).unwrap(), bytes_before);
        assert_eq!(
            target_store.load_read_only().unwrap().config,
            config,
            "the target must remain readable after rejecting the junction"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_read_only_config_load_accepts_private_directory_without_mutation() {
        use std::os::windows::fs::MetadataExt;

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("private-read-only-root");
        let store = ConfigStore::at_root(root.clone());
        let config = AppConfig::default();
        store.save(&config).unwrap();
        let attributes_before = fs::metadata(&root).unwrap().file_attributes();
        let bytes_before = fs::read(root.join(CONFIG_FILE)).unwrap();
        super::validate_windows_directory_private(&root).unwrap();

        let read_only = store.load_read_only().unwrap();
        assert_eq!(read_only.config, config);
        assert_eq!(read_only.provenance, ConfigProvenance::LocalConfiguration);
        assert_eq!(
            fs::metadata(&root).unwrap().file_attributes(),
            attributes_before
        );
        assert_eq!(fs::read(root.join(CONFIG_FILE)).unwrap(), bytes_before);
        super::validate_windows_directory_private(&root).unwrap();
    }

    #[test]
    fn rpc_url_transport_and_credential_rules_allow_only_local_http() {
        for url in [
            "https://rpc.example.org/evm",
            "http://localhost:8545",
            "http://127.0.0.1:8545",
            "http://[::1]:8545",
        ] {
            assert!(validate_rpc_url(url).is_ok(), "{url}");
        }
        for url in [
            "http://rpc.example.org/evm",
            "ftp://rpc.example.org/evm",
            "https://user:pass@rpc.example.org/evm",
            "https://rpc.example.org/evm#fragment",
            "not a URL",
        ] {
            let error = validate_rpc_url(url).unwrap_err();
            assert!(
                !format!("{error:#}").contains(url),
                "RPC validation errors must not echo URL tokens"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn linux_config_directory_obeys_xdg_and_falls_back_for_relative_values() {
        assert_eq!(
            xdg_config_dir(
                Some(OsStr::new("/tmp/xdg-config")),
                Some(OsStr::new("/home/miner")),
            )
            .unwrap(),
            PathBuf::from("/tmp/xdg-config/astatine")
        );
        assert_eq!(
            xdg_config_dir(
                Some(OsStr::new("relative-config")),
                Some(OsStr::new("/home/miner")),
            )
            .unwrap(),
            PathBuf::from("/home/miner/.config/astatine")
        );
        assert!(xdg_config_dir(None, None).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_config_directory_requires_appdata() {
        assert!(windows_config_dir(None).is_err());
        assert!(windows_config_dir(Some(OsStr::new(""))).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_config_directory_uses_appdata_and_private_storage_handles_unicode_paths() {
        let app_data = OsStr::new(r"C:\Users\miner\AppData\Roaming");
        assert_eq!(
            windows_config_dir(Some(app_data)).unwrap(),
            PathBuf::from(r"C:\Users\miner\AppData\Roaming\Astatine")
        );

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("Astatine ü data");
        let store = ConfigStore::at_root(root);
        let config = AppConfig {
            network: Network::Testnet,
            ..AppConfig::default()
        };
        store.save(&config).unwrap();
        assert_eq!(store.load().unwrap(), config);

        let address = alloy_primitives::Address::with_last_byte(0x42);
        store
            .store_keystore(address, b"private-keystore-bytes")
            .unwrap();
        assert_eq!(
            store.read_keystore(address).unwrap(),
            b"private-keystore-bytes"
        );

        let first_lock = store.lock_transaction_journal().unwrap();
        assert!(store.lock_transaction_journal().is_err());
        drop(first_lock);
        assert!(store.lock_transaction_journal().is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn windows_reparse_point_storage_roots_are_rejected() {
        use std::process::Command;

        let temporary = tempfile::tempdir().unwrap();
        let target = temporary.path().join("target");
        let junction = temporary.path().join("private-root-junction");
        std::fs::create_dir(&target).unwrap();
        let result = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "could not create test junction: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(
            ConfigStore::at_root(junction)
                .save(&AppConfig::default())
                .is_err()
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_existing_directories_without_protected_dacl_are_rejected() {
        // A pre-existing directory created with default inherited ACLs must
        // fail closed instead of being auto-repaired or silently adopted.
        // Uses only isolated synthetic directories; no credential store.
        // `at_raw_root` bypasses the `at_root` test-harness upgrade so this
        // exercises production rejection.
        let temporary = tempfile::tempdir().unwrap();
        let insecure = temporary.path().join("insecure-existing-root");
        std::fs::create_dir(&insecure).unwrap();
        let error = ConfigStore::at_raw_root(insecure.clone())
            .save(&AppConfig::default())
            .expect_err("an inherited-ACL directory must not be adopted as private state");
        let message = format!("{error:#}");
        assert!(
            message.contains("unsafe ACL") || message.contains("private storage"),
            "unexpected rejection reason: {message}"
        );
        assert!(
            insecure.is_dir(),
            "rejected private state must be left in place for manual remediation"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_private_files_without_restricted_dacl_are_rejected() {
        // Files outside a validated private directory inherit a broadened
        // DACL and must be rejected when private permissions are required,
        // while external imports (`restrict == false`) still only reject
        // reparse points. No credential store is accessed.
        let temporary = tempfile::tempdir().unwrap();
        let insecure = temporary.path().join("insecure-file-root");
        std::fs::create_dir(&insecure).unwrap();
        let path = insecure.join("candidate.json");
        std::fs::write(&path, b"{\"private\":false}").unwrap();
        let restricted = super::read_regular_limited(&path, 1_024, true);
        assert!(
            restricted.is_err(),
            "a file with an inherited broadened DACL must not satisfy private reads"
        );
        assert!(
            super::read_regular_limited(&path, 1_024, false).is_ok(),
            "external imports must remain readable when only reparse protection applies"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_atomic_replace_refuses_unsafe_target_without_overwriting() {
        // `atomic_write(replace = true)` must validate the existing
        // destination before renaming. Broadening the live config file with
        // `icacls` simulates an unsafe pre-existing target; the subsequent
        // save must fail closed and leave the original bytes intact.
        // Isolated synthetic state only; no credential store.
        use std::process::Command;

        let temporary = tempfile::tempdir().unwrap();
        let store = ConfigStore::at_root(temporary.path().join("Astatine"));
        store.save(&AppConfig::default()).unwrap();
        let path = temporary.path().join("Astatine").join("config.toml");
        let original = std::fs::read(&path).unwrap();
        let grant = Command::new("icacls")
            .arg(&path)
            .args(["/grant", "Everyone:F"])
            .output()
            .expect("Windows icacls must be available for the unsafe-target test");
        assert!(
            grant.status.success(),
            "could not broaden test file DACL: {}",
            String::from_utf8_lossy(&grant.stderr)
        );
        // Sanity: the broadened file must now fail private validation.
        assert!(
            super::read_regular_limited(&path, 16 * 1024, true).is_err(),
            "broadened config file must fail private reads before replace"
        );
        let error = store
            .save(&AppConfig::default())
            .expect_err("replace must refuse an unsafe existing target");
        assert!(
            format!("{error:#}").contains("unsafe"),
            "replace rejection must name the unsafe target: {error:#}"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            original,
            "refused replace must not overwrite the unsafe target"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_inherit_only_dacl_grants_nothing_and_is_rejected() {
        // An inherit-only ACE (`IO`) applies to children, not the object
        // itself. A directory whose only allows are inherit-only is
        // effectively inaccessible yet would previously pass an OICI-only
        // check, so validation must reject it. Isolated synthetic directory;
        // no credential store.
        use std::{os::windows::ffi::OsStrExt, ptr::null_mut};

        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("inherit-only-root");
        let sddl = "D:P(A;OICIIO;FA;;;OW)(A;OICIIO;FA;;;SY)"
            .encode_utf16()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    windows_sys::Win32::Security::Authorization::SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0,
            "test SDDL must convert"
        );
        struct DescriptorGuard(*mut core::ffi::c_void);
        impl Drop for DescriptorGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        windows_sys::Win32::Foundation::LocalFree(self.0);
                    }
                }
            }
        }
        let _guard = DescriptorGuard(descriptor);
        let attributes = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>()
                as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        assert_ne!(
            unsafe {
                windows_sys::Win32::Storage::FileSystem::CreateDirectoryW(
                    wide.as_ptr(),
                    &attributes,
                )
            },
            0,
            "inherit-only test directory must be created"
        );
        let error = super::validate_windows_directory_private(&path)
            .expect_err("inherit-only DACL must not validate as private");
        assert!(
            format!("{error:#}").contains("inherit-only")
                || format!("{error:#}").contains("effective access"),
            "unexpected inherit-only rejection: {error:#}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_current_user_owns_newly_created_private_directory() {
        // The process owner helper must return a valid SID and the protected
        // directory created for the test must pass full validation, binding
        // the happy path to the calling user. A directory owned by a
        // different account cannot be synthesized without elevation, so the
        // cross-user rejection is verified by code inspection plus the
        // `not owned by the current user` guard; this test locks the positive
        // side. No credential store is accessed.
        let current =
            super::windows_current_user_sid_bytes().expect("current user SID must resolve");
        assert!(
            !current.is_empty() && current.len() <= 68,
            "SID length bounds"
        );
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("Astatine-owner-bound");
        let store = ConfigStore::at_root(root.clone());
        store.save(&AppConfig::default()).unwrap();
        super::validate_windows_directory_private(&root)
            .expect("newly created private directory must validate");
    }

    #[cfg(target_os = "linux")]
    const NATIVE_ANCHOR_TEST_SECRET: &[u8] = b"disposable-native-journal-anchor-test";
    const NATIVE_ANCHOR_CHILD_ROOT_ENV: &str = "ASTATINE_NATIVE_ANCHOR_CHILD_ROOT";
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    const DISPOSABLE_CREDENTIAL_STORE_ENV: &str = "ASTATINE_DISPOSABLE_CREDENTIAL_STORE";

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn require_disposable_credential_store() {
        assert_eq!(
            std::env::var(DISPOSABLE_CREDENTIAL_STORE_ENV).as_deref(),
            Ok("1"),
            "refusing to access a native credential store without {DISPOSABLE_CREDENTIAL_STORE_ENV}=1; run through support/linux/run-private-session.sh or set the marker only for a disposable store"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn require_disposable_provider_mode() {
        require_disposable_credential_store();
        assert_eq!(
            std::env::var("ASTATINE_QUALIFICATION_MODE").as_deref(),
            Ok("provider"),
            "native credential-store tests require ASTATINE_QUALIFICATION_MODE=provider"
        );
    }

    #[cfg(target_os = "linux")]
    fn require_disposable_missing_mode() {
        require_disposable_credential_store();
        assert_eq!(
            std::env::var("ASTATINE_QUALIFICATION_MODE").as_deref(),
            Ok("missing"),
            "unavailable Secret Service tests require ASTATINE_QUALIFICATION_MODE=missing"
        );
    }

    #[cfg(target_os = "linux")]
    fn ambient_secret_service_qualification_mode() -> String {
        require_disposable_credential_store();
        let mode = std::env::var("ASTATINE_QUALIFICATION_MODE").expect(
            "ambient Secret Service qualification requires ASTATINE_QUALIFICATION_MODE=locked, no-default, or missing",
        );
        assert!(
            mode == "locked" || mode == "no-default" || mode == "missing",
            "ambient Secret Service qualification only permits locked, no-default, or missing mode, got {mode:?}"
        );
        super::validate_private_native_test_context(None, false).expect(
            "ambient Secret Service probes require the verified private qualification session",
        );
        mode
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    #[ignore = "child probe; invoked by native_journal_anchor_persists_across_processes_and_is_root_scoped"]
    fn native_anchor_child_reads_secret() {
        let _root = std::env::var_os(NATIVE_ANCHOR_CHILD_ROOT_ENV).expect(
            "native anchor child probe requires ASTATINE_NATIVE_ANCHOR_CHILD_ROOT from its parent test",
        );
        require_disposable_provider_mode();
        #[cfg(not(target_os = "linux"))]
        panic!("native anchor restart qualification is unqualified outside Linux");
        #[cfg(target_os = "linux")]
        {
            let store = ConfigStore::at_root(PathBuf::from(_root));
            let secret = store
                .read_journal_anchor_from_os_for_test()
                .expect("child process could not read the disposable OS credential")
                .expect("disposable OS credential was absent in the child process");
            assert_eq!(&secret[..], NATIVE_ANCHOR_TEST_SECRET);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "child probe; invoked by native_journal_anchor_persists_across_processes_and_is_root_scoped"]
    fn native_anchor_child_rejects_unavailable_store() {
        let root = std::env::var_os(NATIVE_ANCHOR_CHILD_ROOT_ENV).expect(
            "native anchor unavailable child probe requires ASTATINE_NATIVE_ANCHOR_CHILD_ROOT from its parent test",
        );
        require_disposable_missing_mode();
        let store = ConfigStore::at_root(PathBuf::from(root));
        let error = store
            .read_journal_anchor_from_os_for_test()
            .expect_err("an unavailable Secret Service must fail closed, not look empty");
        assert!(
            !format!("{error:#}").is_empty(),
            "an unavailable credential store must return a useful error"
        );
        assert!(
            store
                .write_journal_anchor_to_os_for_test(NATIVE_ANCHOR_TEST_SECRET)
                .is_err(),
            "an unavailable Secret Service must reject checkpoint writes"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "Linux-only isolated Secret Service qualification; macOS/Windows native stores remain unqualified"]
    fn native_journal_anchor_persists_across_processes_and_is_root_scoped() {
        require_disposable_provider_mode();
        struct DeleteCredentialOnDrop(ConfigStore);
        impl Drop for DeleteCredentialOnDrop {
            fn drop(&mut self) {
                let _ = self.0.delete_native_journal_anchor_for_test();
            }
        }

        let root_a = tempfile::tempdir().unwrap();
        let root_b = tempfile::tempdir().unwrap();
        #[cfg(target_os = "linux")]
        {
            super::validate_private_native_test_context(Some(root_a.path()), true).unwrap();
            super::validate_private_native_test_context(Some(root_b.path()), true).unwrap();
        }
        let store_a = ConfigStore::at_root(root_a.path().to_path_buf());
        let store_b = ConfigStore::at_root(root_b.path().to_path_buf());
        assert_ne!(
            store_a.journal_anchor_account().unwrap(),
            store_b.journal_anchor_account().unwrap(),
            "separate canonical data roots must use separate credential entries"
        );

        // Any non-empty value is an explicit requirement. Unset or empty lets
        // the test report an unavailable native store without failing, while a
        // required store must fail on entry construction, read, or write.
        let require_native = require_native_credential_store(
            std::env::var_os("ASTATINE_REQUIRE_NATIVE_CREDENTIAL_STORE").as_deref(),
        );

        #[cfg(target_os = "linux")]
        {
            let unavailable_root = tempfile::tempdir().unwrap();
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "config::tests::native_anchor_child_rejects_unavailable_store",
                ])
                .env(NATIVE_ANCHOR_CHILD_ROOT_ENV, unavailable_root.path())
                .env(DISPOSABLE_CREDENTIAL_STORE_ENV, "1")
                .env("ASTATINE_QUALIFICATION_MODE", "missing")
                .env(
                    "DBUS_SESSION_BUS_ADDRESS",
                    "unix:path=/definitely-unavailable-astatine-test-bus",
                )
                .output()
                .unwrap();
            assert_child_executed_one_test(&child, "headless Secret Service fail-closed child");
        }

        let credential = match store_a.journal_anchor_entry() {
            Ok(credential) => credential,
            Err(error) => {
                let app_error = store_a.read_journal_anchor_from_os_for_test().expect_err(
                    "entry construction failed but the platform read did not fail closed",
                );
                assert!(
                    !format!("{app_error:#}").is_empty(),
                    "OS credential-store access failures must propagate instead of falling back"
                );
                if require_native {
                    panic!("required native credential store is unavailable: {error:#}");
                }
                eprintln!(
                    "native credential store unavailable; production-equivalent reads failed closed: {error:#}"
                );
                return;
            }
        };
        let _cleanup = DeleteCredentialOnDrop(store_a.clone());

        match credential.get_secret() {
            Err(keyring::Error::NoEntry) => {}
            Err(error) => {
                let app_error = store_a.read_journal_anchor_from_os_for_test().expect_err(
                    "credential-store access failed but the platform read did not fail closed",
                );
                assert!(
                    !format!("{app_error:#}").is_empty(),
                    "OS credential-store access failures must propagate instead of falling back"
                );
                if require_native {
                    panic!("required native credential store is unavailable: {error}");
                }
                eprintln!(
                    "native credential store unavailable; production-equivalent reads failed closed: {error}"
                );
                return;
            }
            Ok(_) => {
                panic!("unique temporary data-root credential unexpectedly already exists")
            }
        }

        eprintln!(
            "native credential store is available; checking persistent writes and data-root isolation"
        );
        let secret = super::Zeroizing::new(NATIVE_ANCHOR_TEST_SECRET.to_vec());
        if let Err(error) = store_a.write_journal_anchor_to_os_for_test(&secret) {
            let app_error = store_a.read_journal_anchor_from_os_for_test().expect_err(
                "credential-store write failed but the platform read did not fail closed",
            );
            assert!(
                !format!("{app_error:#}").is_empty(),
                "failed OS credential writes must propagate instead of falling back"
            );
            if require_native {
                panic!(
                    "required native credential store could not write a disposable entry: {error}"
                );
            }
            eprintln!(
                "native credential store could not write; production-equivalent operations failed closed: {error}"
            );
            return;
        }

        assert_eq!(
            &store_a
                .read_journal_anchor_from_os_for_test()
                .unwrap()
                .unwrap()[..],
            NATIVE_ANCHOR_TEST_SECRET
        );
        assert!(
            store_b
                .read_journal_anchor_from_os_for_test()
                .unwrap()
                .is_none()
        );
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "config::tests::native_anchor_child_reads_secret",
            ])
            .env(NATIVE_ANCHOR_CHILD_ROOT_ENV, root_a.path())
            .env(DISPOSABLE_CREDENTIAL_STORE_ENV, "1")
            .env("ASTATINE_QUALIFICATION_MODE", "provider")
            .output()
            .unwrap();
        assert_child_executed_one_test(&child, "native credential-store restart child");
    }

    #[cfg(target_os = "linux")]
    const LINUX_SECRET_SERVICE_CHILD_ROOT_ENV: &str = "ASTATINE_LINUX_SECRET_SERVICE_CHILD_ROOT";

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "child probe; invoked by linux_secret_service_unavailable_fails_closed_without_native_keyring"]
    fn linux_secret_service_unavailable_child_probe() {
        let root = std::env::var_os(LINUX_SECRET_SERVICE_CHILD_ROOT_ENV).expect(
            "Linux Secret Service child probe requires ASTATINE_LINUX_SECRET_SERVICE_CHILD_ROOT from its parent test",
        );
        require_disposable_missing_mode();
        let store = ConfigStore::at_root(PathBuf::from(root));
        let read_error = store
            .read_journal_anchor_from_os_for_test()
            .expect_err("an unavailable Secret Service must fail closed, not look empty");
        assert!(
            !format!("{read_error:#}").is_empty(),
            "an unavailable credential store must return a useful error"
        );
        assert!(
            store
                .write_journal_anchor_to_os_for_test(b"must-not-persist")
                .is_err(),
            "an unavailable Secret Service must reject checkpoint writes"
        );
        assert!(
            store.read_transaction_journal().unwrap().is_none(),
            "a failed inspection must not create or fall back to a plaintext journal"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_secret_service_child_probe_fails_closed_without_parent_environment() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "config::tests::linux_secret_service_unavailable_child_probe",
            ])
            .env_remove(LINUX_SECRET_SERVICE_CHILD_ROOT_ENV)
            .output()
            .unwrap();
        assert!(
            !child.status.success(),
            "the Linux Secret Service child probe must not silently pass without its parent environment"
        );
        let stdout = String::from_utf8_lossy(&child.stdout);
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(
            stdout.contains("requires ASTATINE_LINUX_SECRET_SERVICE_CHILD_ROOT"),
            "unexpected child probe output: stdout={stdout:?} stderr={stderr:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unavailable_store_children_require_exact_marker_and_missing_mode() {
        let root = tempfile::tempdir().unwrap();
        let native_wrong_mode = guard_child_output(
            "config::tests::native_anchor_child_rejects_unavailable_store",
            NATIVE_ANCHOR_CHILD_ROOT_ENV,
            root.path(),
            Some("1"),
            Some("provider"),
        );
        assert_guard_failure(
            &native_wrong_mode,
            "require ASTATINE_QUALIFICATION_MODE=missing",
            "native unavailable child in provider mode",
        );
        let linux_marker_zero = guard_child_output(
            "config::tests::linux_secret_service_unavailable_child_probe",
            LINUX_SECRET_SERVICE_CHILD_ROOT_ENV,
            root.path(),
            Some("0"),
            Some("missing"),
        );
        assert_guard_failure(
            &linux_marker_zero,
            "without ASTATINE_DISPOSABLE_CREDENTIAL_STORE=1",
            "Linux unavailable child with marker 0",
        );
        let linux_wrong_mode = guard_child_output(
            "config::tests::linux_secret_service_unavailable_child_probe",
            LINUX_SECRET_SERVICE_CHILD_ROOT_ENV,
            root.path(),
            Some("1"),
            Some("provider"),
        );
        assert_guard_failure(
            &linux_wrong_mode,
            "require ASTATINE_QUALIFICATION_MODE=missing",
            "Linux unavailable child in provider mode",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn untrusted_store_child_rejects_unlocked_provider_mode() {
        let root = tempfile::tempdir().unwrap();
        let child = guard_child_output(
            "config::tests::linux_secret_service_untrusted_child_probe",
            LINUX_SECRET_SERVICE_CHILD_ROOT_ENV,
            root.path(),
            Some("1"),
            Some("provider"),
        );
        assert_guard_failure(
            &child,
            "only permits locked, no-default, or missing",
            "untrusted child in provider mode",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn untrusted_store_child_rejects_markers_without_private_session_layout() {
        let root = tempfile::tempdir().unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "config::tests::linux_secret_service_untrusted_child_probe",
                "--nocapture",
            ])
            .env(LINUX_SECRET_SERVICE_CHILD_ROOT_ENV, root.path())
            .env(DISPOSABLE_CREDENTIAL_STORE_ENV, "1")
            .env("ASTATINE_QUALIFICATION_MODE", "missing")
            .env("TMPDIR", root.path())
            .env("HOME", root.path())
            .env("XDG_CONFIG_HOME", root.path())
            .env("XDG_DATA_HOME", root.path())
            .env("XDG_CACHE_HOME", root.path())
            .env("XDG_RUNTIME_DIR", root.path())
            .env("PATH", root.path())
            .env_remove("ASTATINE_REQUIRE_NATIVE_CREDENTIAL_STORE")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("DBUS_STARTER_ADDRESS")
            .env_remove("DBUS_STARTER_BUS_TYPE")
            .env_remove("DBUS_SESSION_BUS_PID")
            .env_remove("GNOME_KEYRING_CONTROL")
            .env_remove("GNOME_KEYRING_PID")
            .env_remove("SSH_AUTH_SOCK")
            .output()
            .unwrap();
        assert_guard_failure(
            &child,
            "outside the private qualification layout",
            "untrusted child with markers but no private qualification layout",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_secret_service_unavailable_fails_closed_without_native_keyring() {
        let root = tempfile::tempdir().unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "config::tests::linux_secret_service_unavailable_child_probe",
                "--nocapture",
            ])
            .env(LINUX_SECRET_SERVICE_CHILD_ROOT_ENV, root.path())
            .env(DISPOSABLE_CREDENTIAL_STORE_ENV, "1")
            .env("ASTATINE_QUALIFICATION_MODE", "missing")
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/definitely-unavailable-astatine-test-bus",
            )
            .env("HOME", root.path())
            .env("XDG_CONFIG_HOME", root.path())
            .output()
            .unwrap();
        assert_child_executed_one_test(&child, "isolated Linux Secret Service failure child");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "child probe; invoked by linux_secret_service_untrusted_on_ambient_bus_fails_closed"]
    fn linux_secret_service_untrusted_child_probe() {
        let root = std::env::var_os(LINUX_SECRET_SERVICE_CHILD_ROOT_ENV).expect(
            "Linux Secret Service untrusted child probe requires ASTATINE_LINUX_SECRET_SERVICE_CHILD_ROOT from its parent test",
        );
        let no_default_mode = ambient_secret_service_qualification_mode() == "no-default";
        let store = ConfigStore::at_root(PathBuf::from(root));
        // The private-session harness removes its disposable HOME and keyring;
        // do not issue an unguarded best-effort native delete during Drop.
        if no_default_mode {
            assert_no_default_secret_service_state();
        }
        let read_result = store.read_journal_anchor_from_os_for_test();
        if no_default_mode {
            assert_no_default_secret_service_state();
        }
        if let Ok(Some(_)) = read_result {
            panic!(
                "a locked, no-default, or unavailable Secret Service exposed a checkpoint secret"
            )
        }
        if no_default_mode {
            assert_no_default_secret_service_state();
        }
        let write_result = store.write_journal_anchor_to_os_for_test(b"must-not-persist");
        if no_default_mode {
            assert_no_default_secret_service_state();
        }
        let write_error = write_result.expect_err(
            "a locked, no-default, or unavailable Secret Service must reject checkpoint writes",
        );
        assert!(
            !format!("{write_error:#}").is_empty(),
            "a rejected checkpoint write must return a useful error"
        );
        assert!(
            store.read_transaction_journal().unwrap().is_none(),
            "a rejected checkpoint write must not create a plaintext transaction journal"
        );
        eprintln!("linux-secret-service-untrusted-child-fail-closed");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a private ambient D-Bus fixture with a locked provider, no default collection, or no provider; run only from Linux qualification"]
    fn linux_secret_service_untrusted_on_ambient_bus_fails_closed() {
        assert_ambient_secret_service_qualification_state();
        let root = tempfile::tempdir().unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--ignored",
                "--exact",
                "config::tests::linux_secret_service_untrusted_child_probe",
                "--nocapture",
            ])
            .env(LINUX_SECRET_SERVICE_CHILD_ROOT_ENV, root.path())
            .env(DISPOSABLE_CREDENTIAL_STORE_ENV, "1")
            .env(
                "ASTATINE_QUALIFICATION_MODE",
                std::env::var("ASTATINE_QUALIFICATION_MODE").unwrap(),
            );
        let child = run_child_with_timeout(
            command,
            std::time::Duration::from_secs(15),
            "ambient-bus Secret Service fail-closed child",
        );
        assert_child_executed_one_test(&child, "ambient-bus Secret Service fail-closed child");
        assert!(
            String::from_utf8_lossy(&child.stderr)
                .contains("linux-secret-service-untrusted-child-fail-closed"),
            "the child must execute the fail-closed assertions: stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
    }

    #[test]
    fn config_round_trip_preserves_wallet_when_network_changes() {
        let root =
            std::env::temp_dir().join(format!("astatine-config-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = ConfigStore::at_root(PathBuf::from(&root));
        let mut config = AppConfig {
            wallet_address: Some("0x0000000000000000000000000000000000000001".to_owned()),
            ..AppConfig::default()
        };
        store.save(&config).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&root).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(root.join("config.toml"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        config.network = Network::Mainnet;
        store.save(&config).unwrap();

        let loaded = store.load().unwrap();
        assert_eq!(loaded.network, Network::Mainnet);
        assert_eq!(loaded.wallet_address, config.wallet_address);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sensitive_file_reads_do_not_follow_symlinks() {
        let root =
            std::env::temp_dir().join(format!("astatine-symlink-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let target = root.join("target.json");
        let symlink = root.join("wallet.json");
        std::fs::write(&target, b"encrypted test data").unwrap();
        std::os::unix::fs::symlink(&target, &symlink).unwrap();

        assert!(read_regular_limited(&symlink, 1_024, false).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sensitive_storage_root_does_not_follow_symlinks() {
        let temporary = tempfile::tempdir().unwrap();
        let target = temporary.path().join("target");
        let linked_root = temporary.path().join("linked-root");
        std::fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, &linked_root).unwrap();

        let store = ConfigStore::at_root(linked_root);
        assert!(store.prepare_wallet_dir().is_err());
        assert!(!target.join("wallets").exists());
    }

    #[cfg(unix)]
    #[test]
    fn journal_lock_retries_until_a_short_holder_releases() {
        let temporary = tempfile::tempdir().unwrap();
        let store = ConfigStore::at_root(temporary.path().to_path_buf());
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (released_tx, released_rx) = std::sync::mpsc::channel();
        let holder_store = store.clone();
        let holder = std::thread::spawn(move || {
            let lock = holder_store.lock_transaction_journal().unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(lock);
            released_tx.send(()).unwrap();
        });
        locked_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let retry_count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let observed_retries = std::sync::Arc::clone(&retry_count);
        let _retry_hook = install_journal_lock_retry_hook(move || {
            let retry = observed_retries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if retry == 1 {
                release_tx.send(()).unwrap();
                released_rx
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .expect("holder must release the lock before the next attempt");
            }
        });
        let acquired = store.lock_transaction_journal();
        drop(_retry_hook);
        assert!(
            (1..=super::JOURNAL_LOCK_RETRY_ATTEMPTS)
                .contains(&retry_count.load(std::sync::atomic::Ordering::SeqCst)),
            "a short holder must be released on the first retry and acquired within the bound"
        );
        holder.join().unwrap();
        let acquired = acquired.expect("lock should be acquired after a short holder releases");
        drop(acquired);
    }

    #[cfg(unix)]
    #[test]
    fn journal_lock_fails_closed_when_held_beyond_the_retry_bound() {
        let temporary = tempfile::tempdir().unwrap();
        let store = ConfigStore::at_root(temporary.path().to_path_buf());
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder_store = store.clone();
        let holder = std::thread::spawn(move || {
            let lock = holder_store.lock_transaction_journal().unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(std::time::Duration::from_secs(5));
            drop(lock);
        });
        locked_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let retry_count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let observed_retries = std::sync::Arc::clone(&retry_count);
        let _retry_hook = install_journal_lock_retry_hook(move || {
            observed_retries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        let error = store.lock_transaction_journal().unwrap_err();
        drop(_retry_hook);
        assert_eq!(
            retry_count.load(std::sync::atomic::Ordering::SeqCst),
            super::JOURNAL_LOCK_RETRY_ATTEMPTS,
            "the lock must make exactly the configured number of retry attempts"
        );
        let _ = release_tx.send(());
        holder.join().unwrap();
        let error_text = format!("{error:#}");
        assert!(
            error_text.contains("another astatine mining process")
                && error_text.contains("operation would block"),
            "a held journal lock must fail closed through the bounded retry: {error_text}"
        );
        let acquired = store
            .lock_transaction_journal()
            .expect("lock should be acquirable after the holder releases");
        drop(acquired);
    }

    #[cfg(unix)]
    #[test]
    fn journal_lock_fd_is_close_on_exec() {
        use std::os::fd::AsRawFd;

        let temporary = tempfile::tempdir().unwrap();
        let store = ConfigStore::at_root(temporary.path().to_path_buf());
        let lock = store.lock_transaction_journal().unwrap();
        // SAFETY: `lock` owns a valid open descriptor.
        let flags = unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_GETFD) };
        assert!(
            flags >= 0,
            "F_GETFD failed: {}",
            std::io::Error::last_os_error()
        );
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "journal lock must not survive exec"
        );
    }

    #[cfg(unix)]
    const JOURNAL_LOCK_CHILD_ROOT_ENV: &str = "ASTATINE_JOURNAL_LOCK_CHILD_ROOT";

    #[cfg(unix)]
    #[test]
    #[ignore = "child probe; invoked by journal_lock_excludes_a_second_process"]
    fn journal_lock_child_observes_contention() {
        let root = std::env::var_os(JOURNAL_LOCK_CHILD_ROOT_ENV).expect(
            "journal lock child probe requires ASTATINE_JOURNAL_LOCK_CHILD_ROOT from its parent test",
        );
        let store = ConfigStore::at_root(PathBuf::from(root));
        let error = store
            .lock_transaction_journal()
            .expect_err("a second process must not acquire a lock held by the parent process");
        let error_text = format!("{error:#}");
        assert!(
            error_text.contains("another astatine mining process")
                && error_text.contains("operation would block"),
            "a cross-process held journal lock must fail closed through the bounded retry: {error_text}"
        );
        eprintln!("journal-lock-child-observed-contention");
    }

    #[cfg(unix)]
    #[test]
    fn journal_lock_excludes_a_second_process() {
        let temporary = tempfile::tempdir().unwrap();
        let store = ConfigStore::at_root(temporary.path().to_path_buf());
        let lock = store.lock_transaction_journal().unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--ignored",
                "--exact",
                "config::tests::journal_lock_child_observes_contention",
                "--nocapture",
            ])
            .env(JOURNAL_LOCK_CHILD_ROOT_ENV, temporary.path());
        let child = run_child_with_timeout(
            command,
            std::time::Duration::from_secs(15),
            "cross-process journal lock contention child",
        );
        assert_child_executed_one_test(&child, "cross-process journal lock contention");
        assert!(
            String::from_utf8_lossy(&child.stderr)
                .contains("journal-lock-child-observed-contention"),
            "the child process must execute the contention assertion: stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        drop(lock);
        drop(
            store
                .lock_transaction_journal()
                .expect("the parent must reacquire the lock after releasing it"),
        );
    }
}
