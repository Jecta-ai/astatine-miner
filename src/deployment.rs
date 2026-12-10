use crate::cli::Network;
use alloy_primitives::{Address, B256, U256};
use anyhow::{Context, Result, bail};
use reqwest::Url;
use serde::Deserialize;
use std::{collections::HashSet, str::FromStr};

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DeploymentManifest {
    pub schema_version: u32,
    pub network: Network,
    pub chain_id: u64,
    pub native_symbol: String,
    pub native_decimals: u8,
    pub primary_rpc: String,
    pub archival_rpc: Option<String>,
    pub mining_enabled: bool,
    #[serde(default)]
    pub submission_fee_wei: Option<u64>,
    #[serde(default)]
    pub solidity_source: Option<SoliditySource>,
    #[serde(default)]
    pub reference_snapshot: Option<ReferenceSnapshot>,
    #[serde(default)]
    pub miner_config: Option<MinerConfigPin>,
    #[serde(default)]
    pub ast_token: Option<TokenPin>,
    #[serde(default)]
    pub nodes: Vec<NodePin>,
    #[serde(default)]
    pub genesis_coordinator: Option<CoordinatorPin>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SoliditySource {
    pub historical_deployment_checkout: String,
    pub work_codec_sha256: String,
    pub compiler: CompilerPin,
    pub miner: SourceRecipe,
    pub coordinator: SourceRecipe,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CompilerPin {
    pub version: String,
    pub sha256: String,
    pub evm_version: String,
    pub optimizer_runs: u32,
    pub bytecode_hash: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SourceRecipe {
    pub commit: String,
    pub tree: String,
    pub standard_json_input_sha256: String,
    pub dependencies: Vec<DependencyPin>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DependencyPin {
    pub path: String,
    pub commit: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ReferenceSnapshot {
    pub block_number: u64,
    pub block_hash: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TokenPin {
    pub address: String,
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    pub total_supply_base_units: String,
    pub owner: String,
    pub bank_denom: String,
    pub token_factory_admin: String,
    pub runtime_code_hash: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NodePin {
    pub id: u8,
    pub address: String,
    pub runtime_code_hash: String,
    pub deployment_tx_hash: String,
    pub deployment_block_number: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MinerConfigPin {
    pub expected_ast_decimals: u8,
    pub total_mining_allocation_base_units: String,
    pub other_allocations_base_units: String,
    pub per_node_allocation_base_units: String,
    pub unassigned_node_remainder_base_units: String,
    pub initial_reward_base_units: String,
    pub initial_target: String,
    pub min_target: String,
    pub max_target: String,
    pub window_secs: u64,
    pub target_spacing_secs: u64,
    pub ema_alpha_bps: u16,
    pub retarget_interval: u64,
    pub retarget_clamp_num: u64,
    pub retarget_clamp_den: u64,
    pub max_header_length: u32,
    pub max_empty_sample_secs: u64,
    pub genesis_authority: String,
    pub safer_a: String,
    pub safer_b: String,
    pub revenue_recipient: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CoordinatorPin {
    pub address: String,
    pub runtime_code_hash: String,
    pub deployment_tx_hash: String,
    pub deployment_block_number: u64,
    pub owner: String,
    pub expected_ast_token: String,
    pub configuration_tx_hash: String,
    pub configuration_block_number: u64,
}

const TESTNET_WORK_CODEC_SHA256: &str =
    "355f4e6c109ea3ee6afdb52091bbec593762a7b202f1c431a8198d2978b9ef77";
const TESTNET_COMPILER_VERSION: &str = "0.8.28+commit.7893614a";
const TESTNET_COMPILER_SHA256: &str =
    "81515b0e53deaa266d549545ccaac0a5a96e6d4e8201c77f673b2c710976d9ea";
const TESTNET_MINER_COMMIT: &str = "2daaf73695e27d8eaa7ba6d8a5ebd0547097afe8";
const TESTNET_MINER_EVM_TREE: &str = "aa840fcd93c580fb81b90cb09fac7d8d4faf80bf";
const TESTNET_MINER_INPUT_SHA256: &str =
    "a5d3b7d912a91bbb42c83352aa849f0c1143d4de7228de42e34395b178796227";
const TESTNET_MINER_DEPENDENCIES: [(&str, &str); 2] = [
    (
        "evm/lib/forge-std",
        "77041d2ce690e692d6e03cc812b57d1ddaa4d505",
    ),
    (
        "evm/lib/openzeppelin-contracts",
        "dbb6104ce834628e473d2173bbc9d47f81a9eec3",
    ),
];
const TESTNET_COORDINATOR_COMMIT: &str = "c710b4d7add5f10de326487d0ff851eb926499c6";
const TESTNET_COORDINATOR_TREE: &str = "f2a2220e3f5ff9d751b82ff655e2e5e436a50891";
const TESTNET_COORDINATOR_INPUT_SHA256: &str =
    "568a625fae501d09886ffb19ebe487c22b74bf245ab226e2ecb35810449a5fb9";

impl DeploymentManifest {
    pub fn load(network: Network) -> Result<Self> {
        let contents = match network {
            Network::Testnet => include_str!("../deployments/testnet.toml"),
            Network::Mainnet => include_str!("../deployments/mainnet.toml"),
        };
        let manifest: Self =
            toml::from_str(contents).context("parse built-in deployment manifest")?;
        manifest.validate(network)?;
        Ok(manifest)
    }

    pub fn validate(&self, expected_network: Network) -> Result<()> {
        let expected_schema = 4;
        if self.schema_version != expected_schema
            || self.network != expected_network
            || self.native_symbol != "INJ"
            || self.native_decimals != 18
        {
            bail!("deployment manifest schema or network identity is invalid");
        }
        for endpoint in std::iter::once(&self.primary_rpc).chain(self.archival_rpc.iter()) {
            let parsed = Url::parse(endpoint).context("parse configured RPC URL")?;
            if parsed.scheme() != "https" {
                bail!("only HTTPS RPC endpoints are permitted");
            }
        }

        let (label, token_name, chain_id) = match expected_network {
            Network::Testnet => ("Testnet", "Astatine Testnet", 1439_u64),
            Network::Mainnet => ("Mainnet", "Astatine", 1776_u64),
        };
        self.validate_mining_deployment(label, token_name, chain_id)?;
        if expected_network == Network::Mainnet {
            validate_mainnet_launch_parameters(self)?;
        }
        Ok(())
    }

    fn validate_mining_deployment(
        &self,
        label: &str,
        token_name: &str,
        chain_id: u64,
    ) -> Result<()> {
        if self.chain_id != chain_id || !self.mining_enabled || self.nodes.len() != 9 {
            bail!("{label} manifest must pin chain {chain_id} and exactly nine mining nodes");
        }
        if self.submission_fee_wei != Some(3_000_000_000_000_000) {
            bail!("{label} manifest must pin the exact 0.003 INJ submission fee");
        }
        let source = self
            .solidity_source
            .as_ref()
            .context(format!("{label} Solidity source provenance is missing"))?;
        validate_source_provenance(source, label)?;
        let snapshot = self
            .reference_snapshot
            .as_ref()
            .context(format!("{label} reference snapshot is missing"))?;
        if snapshot.block_number == 0 {
            bail!("{label} reference snapshot block is invalid");
        }
        parse_hash(&snapshot.block_hash)
            .context(format!("invalid {label} reference block hash"))?;
        let token = self
            .ast_token
            .as_ref()
            .context(format!("{label} AST token pin is missing"))?;
        parse_address(&token.address).context("invalid AST token address")?;
        parse_hash(&token.runtime_code_hash).context("invalid AST token runtime hash")?;
        if token.name != token_name || token.symbol != "AST" || token.decimals != 9 {
            bail!("{label} AST token identity or decimals differ from the verified deployment pin");
        }
        if !token.bank_denom.starts_with("factory/")
            || !token.token_factory_admin.starts_with("inj1")
            || token.bank_denom != format!("factory/{}/AST", token.token_factory_admin)
            || parse_decimal_u256(&token.total_supply_base_units)?.is_zero()
        {
            bail!("{label} AST token identity metadata is incomplete or invalid");
        }
        if parse_address(&token.owner)
            .context("invalid AST token owner address")?
            .is_zero()
        {
            bail!("{label} AST token owner must be nonzero");
        }

        let miner_config = self.miner_config.as_ref().context(format!(
            "{label} miner constructor configuration is missing"
        ))?;
        validate_miner_config(miner_config, token, self.nodes.len(), label)?;

        let coordinator = self
            .genesis_coordinator
            .as_ref()
            .context(format!("{label} Genesis Coordinator pin is missing"))?;
        parse_address(&coordinator.address).context("invalid Genesis Coordinator address")?;
        parse_hash(&coordinator.runtime_code_hash)
            .context("invalid Genesis Coordinator runtime hash")?;
        parse_hash(&coordinator.deployment_tx_hash)
            .context("invalid Genesis Coordinator deployment transaction hash")?;
        parse_hash(&coordinator.configuration_tx_hash)
            .context("invalid Genesis Coordinator configuration transaction hash")?;
        parse_address(&coordinator.owner).context("invalid Genesis Coordinator owner")?;
        parse_address(&coordinator.expected_ast_token)
            .context("invalid Genesis Coordinator AST token")?;
        if coordinator.deployment_block_number == 0
            || coordinator.configuration_block_number == 0
            || !coordinator
                .owner
                .eq_ignore_ascii_case(&miner_config.genesis_authority)
            || !coordinator
                .expected_ast_token
                .eq_ignore_ascii_case(&token.address)
        {
            bail!("{label} Genesis Coordinator provenance or identity is inconsistent");
        }
        let safer_a = parse_address(&miner_config.safer_a)
            .context(format!("invalid {label} safer voter A"))?;
        let safer_b = parse_address(&miner_config.safer_b)
            .context(format!("invalid {label} safer voter B"))?;
        let mut ids = HashSet::with_capacity(9);
        let mut addresses = HashSet::with_capacity(9);
        for (index, node) in self.nodes.iter().enumerate() {
            if node.id != (index + 1) as u8 || !ids.insert(node.id) {
                bail!("{label} node IDs must be unique and ordered 1 through 9");
            }
            let address = parse_address(&node.address).context("invalid miner address")?;
            if address.is_zero()
                || !addresses.insert(address)
                || address == safer_a
                || address == safer_b
            {
                bail!(
                    "{label} miner addresses must be unique, nonzero, and distinct from governance roles"
                );
            }
            parse_hash(&node.runtime_code_hash).context("invalid miner runtime hash")?;
            parse_hash(&node.deployment_tx_hash)
                .context("invalid miner deployment transaction hash")?;
            if node.deployment_block_number == 0 {
                bail!("{label} miner deployment block number is invalid");
            }
        }
        Ok(())
    }
}

fn validate_miner_config(
    config: &MinerConfigPin,
    token: &TokenPin,
    node_count: usize,
    label: &str,
) -> Result<()> {
    if config.expected_ast_decimals != token.decimals {
        bail!("miner AST decimals differ from the pinned token decimals");
    }
    let total_mining = parse_decimal_u256(&config.total_mining_allocation_base_units)?;
    let other_allocations = parse_decimal_u256(&config.other_allocations_base_units)?;
    let per_node = parse_decimal_u256(&config.per_node_allocation_base_units)?;
    let remainder = parse_decimal_u256(&config.unassigned_node_remainder_base_units)?;
    let supply = parse_decimal_u256(&token.total_supply_base_units)?;
    let distributed_allocation = per_node
        .checked_mul(U256::from(node_count))
        .and_then(|value| value.checked_add(remainder))
        .context(format!("{label} nine-node allocation arithmetic overflow"))?;
    let total_allocation = total_mining
        .checked_add(other_allocations)
        .context(format!("{label} AST allocation arithmetic overflow"))?;
    if distributed_allocation != total_mining || total_allocation != supply {
        bail!("{label} AST allocations do not match the pinned token supply");
    }

    let initial_reward = parse_decimal_u256(&config.initial_reward_base_units)?;
    if per_node.is_zero() || initial_reward.is_zero() || initial_reward > per_node {
        bail!("{label} per-node allocation or initial reward is invalid");
    }
    let initial_target = parse_decimal_u256(&config.initial_target)?;
    let min_target = parse_decimal_u256(&config.min_target)?;
    let max_target = parse_decimal_u256(&config.max_target)?;
    if min_target.is_zero()
        || min_target >= max_target
        || initial_target < min_target
        || initial_target > max_target
        || config.window_secs == 0
        || config.target_spacing_secs == 0
        || config.retarget_interval == 0
        || !(1..=10_000).contains(&config.ema_alpha_bps)
        || config.retarget_clamp_den == 0
        || config.retarget_clamp_num <= config.retarget_clamp_den
        || config.max_header_length == 0
        || config.max_header_length > 1_024
        || config.max_empty_sample_secs
            < config
                .window_secs
                .saturating_add(config.target_spacing_secs)
    {
        bail!("{label} miner constructor configuration is invalid");
    }
    let authority = parse_address(&config.genesis_authority)
        .context(format!("invalid {label} genesis authority"))?;
    let safer_a =
        parse_address(&config.safer_a).context(format!("invalid {label} safer voter A"))?;
    let safer_b =
        parse_address(&config.safer_b).context(format!("invalid {label} safer voter B"))?;
    let recipient = parse_address(&config.revenue_recipient)
        .context(format!("invalid {label} revenue recipient"))?;
    if authority.is_zero()
        || safer_a.is_zero()
        || safer_b.is_zero()
        || recipient.is_zero()
        || safer_a == safer_b
        || safer_a == authority
        || safer_b == authority
    {
        bail!("{label} genesis, governance, or fee-revenue roles are invalid");
    }
    Ok(())
}

fn validate_source_provenance(source: &SoliditySource, label: &str) -> Result<()> {
    if source.historical_deployment_checkout != "unknown" {
        bail!("{label} historical deployment checkout must be recorded as unknown");
    }
    if source.work_codec_sha256 != TESTNET_WORK_CODEC_SHA256 {
        bail!("{label} WorkCodec source identity does not match the reviewed source");
    }
    let compiler = &source.compiler;
    if compiler.version != TESTNET_COMPILER_VERSION
        || compiler.sha256 != TESTNET_COMPILER_SHA256
        || compiler.evm_version != "shanghai"
        || compiler.optimizer_runs != 200
        || compiler.bytecode_hash != "none"
    {
        bail!("{label} Solidity compiler recipe does not match the reviewed recipe");
    }
    validate_source_recipe(&source.miner, &format!("{label} miner"))?;
    if source.miner.commit != TESTNET_MINER_COMMIT
        || source.miner.tree != TESTNET_MINER_EVM_TREE
        || source.miner.standard_json_input_sha256 != TESTNET_MINER_INPUT_SHA256
        || source.miner.dependencies.len() != TESTNET_MINER_DEPENDENCIES.len()
        || !TESTNET_MINER_DEPENDENCIES.iter().all(|(path, commit)| {
            source.miner.dependencies.iter().any(|dependency| {
                dependency.path.as_str() == *path && dependency.commit.as_str() == *commit
            })
        })
    {
        bail!("{label} miner source recipe does not match the reviewed provenance");
    }
    validate_source_recipe(&source.coordinator, &format!("{label} Genesis Coordinator"))?;
    if source.coordinator.commit != TESTNET_COORDINATOR_COMMIT
        || source.coordinator.tree != TESTNET_COORDINATOR_TREE
        || source.coordinator.standard_json_input_sha256 != TESTNET_COORDINATOR_INPUT_SHA256
        || !source.coordinator.dependencies.is_empty()
    {
        bail!("{label} Genesis Coordinator source recipe does not match the reviewed provenance");
    }
    Ok(())
}

fn validate_source_recipe(recipe: &SourceRecipe, label: &str) -> Result<()> {
    if !is_commit(&recipe.commit)
        || !is_commit(&recipe.tree)
        || !is_sha256(&recipe.standard_json_input_sha256)
    {
        bail!("{label} source recipe identity is malformed");
    }
    let mut paths = HashSet::with_capacity(recipe.dependencies.len());
    for dependency in &recipe.dependencies {
        if !is_relative_path(&dependency.path)
            || !is_commit(&dependency.commit)
            || !paths.insert(dependency.path.as_str())
        {
            bail!("{label} source dependency pin is malformed or duplicated");
        }
    }
    Ok(())
}

/// The audited Mainnet launch parameters. These are pinned separately from the
/// manifest so an edit to the compiled deployment record cannot silently change
/// consensus parameters or the initial reward.
fn validate_mainnet_launch_parameters(manifest: &DeploymentManifest) -> Result<()> {
    let config = manifest
        .miner_config
        .as_ref()
        .context("Mainnet miner constructor configuration is missing")?;
    let token = manifest
        .ast_token
        .as_ref()
        .context("Mainnet AST token pin is missing")?;
    let expected = [
        (
            "total mining allocation",
            "2943000000000000",
            config.total_mining_allocation_base_units.as_str(),
        ),
        (
            "other allocations",
            "57000000000000",
            config.other_allocations_base_units.as_str(),
        ),
        (
            "per-node allocation",
            "327000000000000",
            config.per_node_allocation_base_units.as_str(),
        ),
        (
            "unassigned remainder",
            "0",
            config.unassigned_node_remainder_base_units.as_str(),
        ),
        (
            "initial reward",
            "1000000000",
            config.initial_reward_base_units.as_str(),
        ),
        (
            "initial target",
            "287572764449606824476448160928209393852129540507099439798438509324970",
            config.initial_target.as_str(),
        ),
        (
            "minimum target",
            "75557863725914323419135",
            config.min_target.as_str(),
        ),
        (
            "maximum target",
            "117789804318558955305553166716194567721832259791707930541440413419507985",
            config.max_target.as_str(),
        ),
    ];
    for (name, expected, actual) in expected {
        if actual != expected {
            bail!("Mainnet {name} differs from the audited launch parameter");
        }
    }
    if token.total_supply_base_units != "3000000000000000"
        || config.expected_ast_decimals != 9
        || config.window_secs != 180
        || config.target_spacing_secs != 180
        || config.ema_alpha_bps != 200
        || config.retarget_interval != 120
        || config.retarget_clamp_num != 3
        || config.retarget_clamp_den != 2
        || config.max_header_length != 64
        || config.max_empty_sample_secs != 360
        || manifest.submission_fee_wei != Some(3_000_000_000_000_000)
    {
        bail!(
            "Mainnet economics, window, retarget, or fee parameters differ from the audited launch parameter set"
        );
    }
    Ok(())
}

fn is_relative_path(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('/')
        && !value.contains('\\')
        && !value.contains(':')
        && value
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn parse_decimal_u256(value: &str) -> Result<U256> {
    U256::from_str(value).with_context(|| format!("invalid deployment integer {value}"))
}

pub fn parse_address(value: &str) -> Result<Address> {
    Address::from_str(value).map_err(|_| anyhow::anyhow!("invalid EVM address"))
}

pub fn parse_hash(value: &str) -> Result<B256> {
    B256::from_str(value).map_err(|_| anyhow::anyhow!("invalid bytes32"))
}

fn is_commit(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_testnet_rejected(mutate: impl FnOnce(&mut DeploymentManifest)) {
        let mut manifest = DeploymentManifest::load(Network::Testnet).unwrap();
        mutate(&mut manifest);
        assert!(manifest.validate(Network::Testnet).is_err());
    }

    #[test]
    fn built_in_testnet_registry_is_pinned_and_complete() {
        let manifest = DeploymentManifest::load(Network::Testnet).unwrap();
        assert_eq!(manifest.schema_version, 4);
        assert_eq!(manifest.chain_id, 1439);
        assert_eq!(manifest.nodes.len(), 9);
        assert!(manifest.mining_enabled);
        assert_eq!(manifest.submission_fee_wei, Some(3_000_000_000_000_000));
        let token = manifest.ast_token.as_ref().unwrap();
        assert_eq!(token.address, "0x32F22e020C9d76B6d3019034283Ac6392Af5c4d9");
        assert_eq!(token.name, "Astatine Testnet");
        assert_eq!(token.symbol, "AST");
        assert_eq!(token.decimals, 9);
        assert_eq!(token.total_supply_base_units, "3000000000000000");
        assert_eq!(token.owner, "0x39Fa16717A874367CB33AE8312b7ec9170137e71");
        assert_eq!(
            token.bank_denom,
            "factory/inj188apvut6sapk0jen46p39dlvj9cpxln320uteu/AST"
        );
        assert_eq!(
            token.token_factory_admin,
            "inj188apvut6sapk0jen46p39dlvj9cpxln320uteu"
        );
        assert_eq!(
            token.runtime_code_hash,
            "0x374e8e354b84990e6fb359b78f1b32e4c56c857facd619ceb223d5ed270b4d1d"
        );
        let source = manifest.solidity_source.as_ref().unwrap();
        assert_eq!(source.historical_deployment_checkout, "unknown");
        assert_eq!(
            source.work_codec_sha256,
            "355f4e6c109ea3ee6afdb52091bbec593762a7b202f1c431a8198d2978b9ef77"
        );
        assert_eq!(source.compiler.version, "0.8.28+commit.7893614a");
        assert_eq!(
            source.compiler.sha256,
            "81515b0e53deaa266d549545ccaac0a5a96e6d4e8201c77f673b2c710976d9ea"
        );
        assert_eq!(source.compiler.evm_version, "shanghai");
        assert_eq!(source.compiler.optimizer_runs, 200);
        assert_eq!(source.compiler.bytecode_hash, "none");
        assert_eq!(
            source.miner.commit,
            "2daaf73695e27d8eaa7ba6d8a5ebd0547097afe8"
        );
        assert_eq!(
            source.miner.tree,
            "aa840fcd93c580fb81b90cb09fac7d8d4faf80bf"
        );
        assert_eq!(
            source.miner.standard_json_input_sha256,
            "a5d3b7d912a91bbb42c83352aa849f0c1143d4de7228de42e34395b178796227"
        );
        assert_eq!(source.miner.dependencies.len(), 2);
        assert_eq!(source.miner.dependencies[0].path, "evm/lib/forge-std");
        assert_eq!(
            source.miner.dependencies[0].commit,
            "77041d2ce690e692d6e03cc812b57d1ddaa4d505"
        );
        assert_eq!(
            source.miner.dependencies[1].path,
            "evm/lib/openzeppelin-contracts"
        );
        assert_eq!(
            source.miner.dependencies[1].commit,
            "dbb6104ce834628e473d2173bbc9d47f81a9eec3"
        );
        assert_eq!(
            source.coordinator.commit,
            "c710b4d7add5f10de326487d0ff851eb926499c6"
        );
        assert_eq!(
            source.coordinator.tree,
            "f2a2220e3f5ff9d751b82ff655e2e5e436a50891"
        );
        assert_eq!(
            source.coordinator.standard_json_input_sha256,
            "568a625fae501d09886ffb19ebe487c22b74bf245ab226e2ecb35810449a5fb9"
        );
        assert!(source.coordinator.dependencies.is_empty());
        let snapshot = manifest.reference_snapshot.as_ref().unwrap();
        assert_eq!(snapshot.block_number, 151039510);
        assert_eq!(
            snapshot.block_hash,
            "0x35b2c23c89b6b4e9f56b0a7d179339619dcd9ba5075fbbb2b6d2c1192063ccbf"
        );
        let config = manifest.miner_config.as_ref().unwrap();
        assert_eq!(config.expected_ast_decimals, 9);
        assert_eq!(
            config.total_mining_allocation_base_units,
            "2943000000000000"
        );
        assert_eq!(config.other_allocations_base_units, "57000000000000");
        assert_eq!(config.per_node_allocation_base_units, "327000000000000");
        assert_eq!(config.unassigned_node_remainder_base_units, "0");
        assert_eq!(config.initial_reward_base_units, "1380000000000");
        assert_eq!(
            config.initial_target,
            "287572764449606824476448160928209393852129540507099439798438509324970"
        );
        assert_eq!(config.min_target, "75557863725914323419135");
        assert_eq!(
            config.max_target,
            "117789804318558955305553166716194567721832259791707930541440413419507985"
        );
        assert_eq!(config.window_secs, 180);
        assert_eq!(config.target_spacing_secs, 180);
        assert_eq!(config.ema_alpha_bps, 200);
        assert_eq!(config.retarget_interval, 120);
        assert_eq!(config.retarget_clamp_num, 3);
        assert_eq!(config.retarget_clamp_den, 2);
        assert_eq!(config.max_header_length, 64);
        assert_eq!(config.max_empty_sample_secs, 360);
        assert_eq!(
            config.genesis_authority,
            "0x7292b8ef9d9cdec82c5047d957ee799701026f24"
        );
        assert_eq!(config.safer_a, "0xDbdBb186e2D2941381d8F053346E1b80A0f2e20D");
        assert_eq!(config.safer_b, "0x3DFBC94B0b8D5A73553250604300B1bAFDC2A4DD");
        assert_eq!(
            config.revenue_recipient,
            "0xf7724Db8016a169eD9536934EDcEf7FB029a9467"
        );
        let expected_nodes: [(u8, &str, &str, u64); 9] = [
            (
                1,
                "0x15Dc2c5CbD78d8E98123832Ffc54df46cAbe268D",
                "0xa55cdf586d68bf4bb784a121e8baf71481c779ec680807bb44d084b28b62dfc1",
                151019615,
            ),
            (
                2,
                "0x98Ce85AbC62D54451e8a578ec53e385e397B58C7",
                "0x5af5a7928db8152c8d2a7da0bd3914d26c3a466eff97886d259962256d7ef776",
                151019639,
            ),
            (
                3,
                "0x52b77172A8640508DAe5323Fa8f467c1a539b4AF",
                "0xe9847deb1abf74842616f6d6f1c7082c14e320a7c79eb3aab57dd0269ceb948e",
                151019661,
            ),
            (
                4,
                "0x9ed1AEbff9C859Cd06e3aab7EB7e4d2e5ef423aE",
                "0x126436015ae67e136cf21e08e9934e1c726b08cb64076612e039e14dcd957c67",
                151019685,
            ),
            (
                5,
                "0x53dA8b99777cd5816124FC9aC1c32243E8675198",
                "0x6c088983445276d55ab5644655a2c8c3e7189fcf179583f22192bc3c05ad3180",
                151019708,
            ),
            (
                6,
                "0x2e606AA4e6dadACCb84F761D19cCC82c834767bc",
                "0x712438ad6494b09aad1adf6c4e0a826b960a1581a171f5886812c2849a65ffab",
                151019732,
            ),
            (
                7,
                "0x84cceD3fd0CE1DE2576551eDAa2f599833A800CB",
                "0xaae702bfdb99679915817bf6cb3cb32c33730cbe3f75bfec0a5ca51a18416ef4",
                151019758,
            ),
            (
                8,
                "0xDF62bab18ab91BC6d62bD3e5Fb0462cEcC23779C",
                "0x671a171b037208ddcb7ff472886db4a2aa983a17f9270bac11b35c36f446433e",
                151019783,
            ),
            (
                9,
                "0x6E2f0De7414dE4Cce9Acf46CEA005159acbD9C91",
                "0x9a58482ff276f701e239a789414ed7ee919319b60cb5c64bd91b56d8e7469f35",
                151019806,
            ),
        ];
        for (node, (id, address, tx_hash, block_number)) in
            manifest.nodes.iter().zip(expected_nodes)
        {
            assert_eq!(node.id, id);
            assert_eq!(node.address, address);
            assert_eq!(node.deployment_tx_hash, tx_hash);
            assert_eq!(node.deployment_block_number, block_number);
            assert_eq!(
                node.runtime_code_hash,
                "0x37774edbd1c7e47813a17c3748b039da893e666df8ea633fabc6f0d189eab8c4"
            );
        }
        let coordinator = manifest.genesis_coordinator.as_ref().unwrap();
        assert_eq!(
            coordinator.address,
            "0x8a9AD6eCFA1B9E98D74AfA22819C4f3107c3c74b"
        );
        assert_eq!(
            coordinator.runtime_code_hash,
            "0x07b5fe5d76805e9b981a41d461351f8d9bbb12476a73d2d81230a7f93d25777f"
        );
        assert_eq!(
            coordinator.deployment_tx_hash,
            "0x0ee91e369933cbc43af852f251b11f729c9090d13e33dee1842e9afc86e61785"
        );
        assert_eq!(coordinator.deployment_block_number, 151020320);
        assert_eq!(
            coordinator.owner,
            "0x7292b8Ef9D9CdeC82c5047d957eE799701026F24"
        );
        assert_eq!(
            coordinator.expected_ast_token,
            "0x32F22e020C9d76B6d3019034283Ac6392Af5c4d9"
        );
        assert_eq!(
            coordinator.configuration_tx_hash,
            "0xa9da11ee56b0acb79c41eb066d889dd7846119f8834ee2b9e9000fb1bb414426"
        );
        assert_eq!(coordinator.configuration_block_number, 151021119);
    }

    #[test]
    fn testnet_registry_rejects_old_submission_fee_and_incomplete_node_set() {
        let manifest = DeploymentManifest::load(Network::Testnet).unwrap();
        let mut old_fee = manifest.clone();
        old_fee.submission_fee_wei = Some(10_000_000_000_000_000);
        assert!(old_fee.validate(Network::Testnet).is_err());

        let mut old_schema = manifest.clone();
        old_schema.schema_version = 3;
        assert!(old_schema.validate(Network::Testnet).is_err());

        let mut missing_node = manifest;
        missing_node.nodes.pop();
        assert!(missing_node.validate(Network::Testnet).is_err());
    }

    #[test]
    fn testnet_registry_rejects_old_token_or_coordinator_identity() {
        let manifest = DeploymentManifest::load(Network::Testnet).unwrap();
        let mut old_token = manifest.clone();
        old_token.ast_token.as_mut().unwrap().name = "Astatine".to_owned();
        assert!(old_token.validate(Network::Testnet).is_err());

        let mut old_coordinator = manifest;
        old_coordinator
            .genesis_coordinator
            .as_mut()
            .unwrap()
            .expected_ast_token = "0x8D1d98b79C45e59fF69b38E1162977B1329e7D86".to_owned();
        assert!(old_coordinator.validate(Network::Testnet).is_err());
    }

    #[test]
    fn testnet_source_schema_rejects_historical_checkout_claims() {
        let raw = include_str!("../deployments/testnet.toml");
        let with_checkout = raw.replace(
            "historical-deployment-checkout = \"unknown\"",
            "historical-deployment-checkout = \"unknown\"\nobserved-deployment-checkout = \"21bc1c4a05f0d528312236c48a2aa94485c1f75f\"",
        );
        assert!(toml::from_str::<DeploymentManifest>(&with_checkout).is_err());

        let with_branch = raw.replace(
            "historical-deployment-checkout = \"unknown\"",
            "historical-deployment-checkout = \"unknown\"\nobserved-deployment-branch = \"feature/remove-mining-admin-controls\"",
        );
        assert!(toml::from_str::<DeploymentManifest>(&with_branch).is_err());

        let with_label = raw.replace(
            "historical-deployment-checkout = \"unknown\"",
            "historical-deployment-checkout = \"unknown\"\ndeployment-label-reference = \"21bc1c4a05f0d528312236c48a2aa94485c1f75f\"",
        );
        assert!(toml::from_str::<DeploymentManifest>(&with_label).is_err());

        let with_work_codec_assertion = raw.replace(
            "historical-deployment-checkout = \"unknown\"",
            "historical-deployment-checkout = \"unknown\"\nwork-codec-identical-to-canonical-main = true",
        );
        assert!(toml::from_str::<DeploymentManifest>(&with_work_codec_assertion).is_err());

        assert_testnet_rejected(|manifest| {
            manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .historical_deployment_checkout =
                "21bc1c4a05f0d528312236c48a2aa94485c1f75f".to_owned();
        });
        assert_testnet_rejected(|manifest| {
            manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .historical_deployment_checkout = "Unknown".to_owned();
        });
    }

    #[test]
    fn testnet_source_schema_requires_full_input_identity() {
        let raw = include_str!("../deployments/testnet.toml");
        // Remove only the line contents so the mutation also works when the
        // checked-out manifest uses CRLF line endings on Windows.
        let miner_without_input = raw.replace(
            "standard-json-input-sha256 = \"a5d3b7d912a91bbb42c83352aa849f0c1143d4de7228de42e34395b178796227\"",
            "",
        );
        assert!(miner_without_input != raw);
        assert!(toml::from_str::<DeploymentManifest>(&miner_without_input).is_err());

        let coordinator_without_input = raw.replace(
            "standard-json-input-sha256 = \"568a625fae501d09886ffb19ebe487c22b74bf245ab226e2ecb35810449a5fb9\"",
            "",
        );
        assert!(coordinator_without_input != raw);
        assert!(toml::from_str::<DeploymentManifest>(&coordinator_without_input).is_err());

        let coordinator_without_dependencies = raw.replace("dependencies = []", "");
        assert!(coordinator_without_dependencies != raw);
        assert!(toml::from_str::<DeploymentManifest>(&coordinator_without_dependencies).is_err());

        let miner_with_extra = raw.replace(
            "[solidity-source.miner]",
            "[solidity-source.miner]\noutput-sha256 = \"3bc688e207d9c0e733a62b46a65fb399ee92e5392c1e0b1fee6fd6a12b5b68aa\"",
        );
        assert!(toml::from_str::<DeploymentManifest>(&miner_with_extra).is_err());
    }

    #[test]
    fn testnet_source_schema_rejects_malformed_or_weakened_recipes() {
        assert_testnet_rejected(|manifest| {
            manifest.solidity_source.as_mut().unwrap().miner.commit = "0".repeat(39);
        });
        assert_testnet_rejected(|manifest| {
            manifest.solidity_source.as_mut().unwrap().miner.tree = "z".repeat(40);
        });
        assert_testnet_rejected(|manifest| {
            manifest.solidity_source.as_mut().unwrap().miner.commit = "1".repeat(40);
        });
        assert_testnet_rejected(|manifest| {
            manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .miner
                .standard_json_input_sha256 = "a5d3".to_owned();
        });
        assert_testnet_rejected(|manifest| {
            manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .coordinator
                .commit = "3".repeat(40);
        });
        assert_testnet_rejected(|manifest| {
            manifest.solidity_source.as_mut().unwrap().coordinator.tree = "4".repeat(40);
        });
        assert_testnet_rejected(|manifest| {
            manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .coordinator
                .standard_json_input_sha256 = "5".repeat(64);
        });
        assert_testnet_rejected(|manifest| {
            manifest.solidity_source.as_mut().unwrap().compiler.version = "0.8.27".to_owned();
        });
        assert_testnet_rejected(|manifest| {
            manifest.solidity_source.as_mut().unwrap().compiler.sha256 = "6".repeat(64);
        });
        assert_testnet_rejected(|manifest| {
            manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .compiler
                .evm_version = "paris".to_owned();
        });
        assert_testnet_rejected(|manifest| {
            manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .compiler
                .optimizer_runs = 1;
        });
        assert_testnet_rejected(|manifest| {
            manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .compiler
                .bytecode_hash = "ipfs".to_owned();
        });
        assert_testnet_rejected(|manifest| {
            manifest.solidity_source.as_mut().unwrap().work_codec_sha256 = "7".repeat(64);
        });
    }

    #[test]
    fn testnet_source_schema_requires_dependency_identity() {
        assert_testnet_rejected(|manifest| {
            manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .miner
                .dependencies
                .clear();
        });
        assert_testnet_rejected(|manifest| {
            let dependencies = &mut manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .miner
                .dependencies;
            let first_path = dependencies[0].path.clone();
            let first_commit = dependencies[0].commit.clone();
            dependencies[1].path = first_path;
            dependencies[1].commit = first_commit;
        });
        assert_testnet_rejected(|manifest| {
            manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .miner
                .dependencies[0]
                .path = "/Users/example/forge-std".to_owned();
        });
        assert_testnet_rejected(|manifest| {
            manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .miner
                .dependencies[0]
                .commit = "not-a-commit".to_owned();
        });
        assert_testnet_rejected(|manifest| {
            manifest
                .solidity_source
                .as_mut()
                .unwrap()
                .coordinator
                .dependencies
                .push(DependencyPin {
                    path: "lib/astatineEVM".to_owned(),
                    commit: "eb9ea498ed4da10536cd6b4d5d8b55cf38e8aa30".to_owned(),
                });
        });
    }

    #[test]
    fn built_in_mainnet_registry_is_pinned_and_complete() {
        let manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
        assert_eq!(manifest.schema_version, 4);
        assert_eq!(manifest.chain_id, 1776);
        assert_eq!(manifest.nodes.len(), 9);
        assert!(manifest.mining_enabled);
        assert_eq!(manifest.submission_fee_wei, Some(3_000_000_000_000_000));
        let token = manifest.ast_token.as_ref().unwrap();
        assert_eq!(token.name, "Astatine");
        assert_eq!(token.symbol, "AST");
        assert_eq!(token.decimals, 9);
        assert_eq!(token.total_supply_base_units, "3000000000000000");
        let config = manifest.miner_config.as_ref().unwrap();
        assert_eq!(config.initial_reward_base_units, "1000000000");
        assert_eq!(config.per_node_allocation_base_units, "327000000000000");
        assert_eq!(config.window_secs, 180);
        let coordinator = manifest.genesis_coordinator.as_ref().unwrap();
        assert_eq!(
            coordinator.expected_ast_token.to_ascii_lowercase(),
            token.address.to_ascii_lowercase()
        );
        assert_eq!(manifest.nodes[0].id, 1);
        assert_eq!(manifest.nodes[8].id, 9);
    }

    #[test]
    fn mainnet_registry_rejects_parameter_drift_and_incomplete_pins() {
        let mut manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
        manifest
            .miner_config
            .as_mut()
            .unwrap()
            .initial_reward_base_units = "1380000000000".to_owned();
        assert!(manifest.validate(Network::Mainnet).is_err());

        let mut manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
        manifest.ast_token.as_mut().unwrap().name = "Astatine Testnet".to_owned();
        assert!(manifest.validate(Network::Mainnet).is_err());

        let mut manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
        manifest.nodes.pop();
        assert!(manifest.validate(Network::Mainnet).is_err());

        let mut manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
        manifest.chain_id = 1439;
        assert!(manifest.validate(Network::Mainnet).is_err());

        let mut manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
        manifest.mining_enabled = false;
        assert!(manifest.validate(Network::Mainnet).is_err());

        let mut manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
        manifest.nodes[3].runtime_code_hash = "0xnot-a-runtime-hash".to_owned();
        assert!(manifest.validate(Network::Mainnet).is_err());

        let mut manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
        manifest.ast_token.as_mut().unwrap().decimals = 8;
        assert!(manifest.validate(Network::Mainnet).is_err());

        let mut manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
        manifest.submission_fee_wei = Some(1);
        assert!(manifest.validate(Network::Mainnet).is_err());

        let mut manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
        manifest.ast_token.as_mut().unwrap().bank_denom = "factory/inj1wrong/AST".to_owned();
        assert!(manifest.validate(Network::Mainnet).is_err());

        let mut manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
        manifest.nodes.swap(0, 8);
        assert!(manifest.validate(Network::Mainnet).is_err());
    }
}
