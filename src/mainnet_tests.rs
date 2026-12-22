//! Mainnet chain-binding and journal-isolation qualification tests.
//!
//! These tests are deterministic and never contact a live RPC. They exercise
//! the compiled Mainnet deployment pin, the chain-scoped journal layout, the
//! authenticated cross-network boundary, and the signed-request chain binding.
//! Live-transaction lifecycle behavior remains covered by the existing local
//! Anvil harness with its Testnet profile; this module proves that Mainnet
//! state can never be reinterpreted as Testnet state or vice versa.

use super::*;
use crate::cli::Network;
use crate::config::{AppConfig, ConfigStore};
use crate::deployment::DeploymentManifest;
use std::path::PathBuf;
use tempfile::tempdir;

fn wallet() -> Address {
    Address::with_last_byte(0x77)
}

fn config_for(network: Network) -> AppConfig {
    AppConfig {
        network,
        wallet_address: Some(format!("{:#x}", wallet())),
        per_session_spending_limit_inj: "1".to_owned(),
        ..AppConfig::default()
    }
}

fn sample_entry(chain_id: u64) -> TransactionEntry {
    TransactionEntry {
        chain_id,
        contract: format!("{:#x}", Address::with_last_byte(0x51)),
        node_id: 1,
        window_id: 9,
        action: TransactionAction::SubmitProof,
        session_id: "session".to_owned(),
        wallet: format!("{:#x}", wallet()),
        nonce: 7,
        transaction_hash: format!("{:#x}", B256::with_last_byte(0x21)),
        value_wei: "3000000000000000".to_owned(),
        max_fee_per_gas_wei: "1000000000".to_owned(),
        max_priority_fee_per_gas_wei: None,
        gas_limit: 21000,
        maximum_exposure_wei: "21000300000000000000".to_owned(),
        status: TransactionStatus::Prepared,
        receipt_verification: ReceiptVerification::Unverified,
        actual_cost_wei: None,
        last_known_cost_wei: None,
        outcome: None,
        reward_outcome: None,
        reward_block: None,
        reward_block_hash: None,
        reward_confirmations: 0,
        reward_confirmed: false,
        reward_forward_destination: None,
        reward_forward_status: None,
        reward_forward_error: None,
        forward_payout_id: None,
        forward_source_proof_hash: None,
        forward_source_contract: None,
        forward_amount_wei: None,
        forward_reward_block: None,
        forward_reward_block_hash: None,
        proof_nonce: Some(42),
        proof_hash: Some(format!("{:#x}", B256::with_last_byte(0x31))),
        header_hex: Some("00".to_owned()),
        receipt_block: None,
        receipt_block_hash: None,
        receipt_status: None,
        confirmations: 0,
        confirmations_required: 3,
        created_unix_secs: 1,
    }
}

#[test]
fn network_chain_ids_are_exact_and_distinct() {
    assert_eq!(Network::Testnet.chain_id(), 1439);
    assert_eq!(Network::Mainnet.chain_id(), 1776);
    assert_ne!(Network::Testnet.chain_id(), Network::Mainnet.chain_id());
}

#[test]
fn compiled_mainnet_deployment_is_complete_and_audited() {
    let manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
    assert!(manifest.mining_enabled);
    assert_eq!(manifest.chain_id, Network::Mainnet.chain_id());
    assert_eq!(manifest.nodes.len(), 9);
    let config = manifest.miner_config.as_ref().unwrap();
    assert_eq!(config.initial_reward_base_units, "1000000000");
    assert_eq!(config.window_secs, 180);
    let token = manifest.ast_token.as_ref().unwrap();
    assert_eq!(token.decimals, 9);
    assert_eq!(token.name, "Astatine");
    assert_eq!(token.address, "0x3Edb0925Ea916CB5B97001b68a5e800efef2006e");
    assert_eq!(token.owner, "0x0000000000000000000000000000000000000000");
    assert_eq!(
        token.runtime_code_hash,
        "0x374e8e354b84990e6fb359b78f1b32e4c56c857facd619ceb223d5ed270b4d1d"
    );
    let snapshot = manifest.reference_snapshot.as_ref().unwrap();
    assert_eq!(snapshot.block_number, 195474422);
    assert_eq!(
        snapshot.block_hash,
        "0xabb9a6d4e012f92691361dcc8947d8e894c50bd427d8d8d51698102bd2b4d66f"
    );
}

#[test]
fn a_testnet_manifest_cannot_validate_as_mainnet_or_the_reverse() {
    let testnet = DeploymentManifest::load(Network::Testnet).unwrap();
    assert!(testnet.validate(Network::Mainnet).is_err());
    let mainnet = DeploymentManifest::load(Network::Mainnet).unwrap();
    assert!(mainnet.validate(Network::Testnet).is_err());
}

#[test]
fn journal_entry_chain_is_bound_to_the_expected_chain() {
    let contract_key = format!("{:#x}", Address::with_last_byte(0x51));
    let mut mainnet = JournalState::default();
    mainnet
        .proof_attempted_through
        .insert(contract_key.clone(), 9);
    mainnet
        .entries
        .push(sample_entry(Network::Mainnet.chain_id()));
    validate_journal(&mainnet, Network::Mainnet.chain_id()).unwrap();
    assert!(validate_journal(&mainnet, Network::Testnet.chain_id()).is_err());

    let mut testnet = JournalState::default();
    testnet.proof_attempted_through.insert(contract_key, 9);
    testnet
        .entries
        .push(sample_entry(Network::Testnet.chain_id()));
    validate_journal(&testnet, Network::Testnet.chain_id()).unwrap();
    assert!(validate_journal(&testnet, Network::Mainnet.chain_id()).is_err());
}

#[test]
fn mainnet_and_testnet_journals_are_independent_and_preserve_testnet_bytes() {
    let root = tempdir().unwrap();
    let store = ConfigStore::at_root(PathBuf::from(root.path()));
    let testnet_config = config_for(Network::Testnet);
    let mainnet_config = config_for(Network::Mainnet);

    let testnet = TransactionJournal::open(&store, &testnet_config, wallet()).unwrap();
    assert_eq!(testnet.chain_id, 1439);
    drop(testnet);
    let testnet_path = store
        .journal_scoped(1439)
        .transaction_journal_path_for_test()
        .unwrap();
    let testnet_before = std::fs::read(&testnet_path).unwrap();

    let mainnet = TransactionJournal::open(&store, &mainnet_config, wallet()).unwrap();
    assert_eq!(mainnet.chain_id, 1776);
    drop(mainnet);
    let mainnet_path = store
        .journal_scoped(1776)
        .transaction_journal_path_for_test()
        .unwrap();
    assert_ne!(testnet_path, mainnet_path);
    assert!(mainnet_path.ends_with("chain-1776/transactions/journal.json"));
    assert!(mainnet_path.exists());
    assert_eq!(
        std::fs::read(&testnet_path).unwrap(),
        testnet_before,
        "opening a Mainnet journal must not rewrite Testnet history"
    );

    let testnet_snapshot = TransactionJournal::inspect_session(&store, &testnet_config).unwrap();
    let mainnet_snapshot = TransactionJournal::inspect_session(&store, &mainnet_config).unwrap();
    assert_ne!(testnet_snapshot.session_id, mainnet_snapshot.session_id);
}

#[test]
fn copying_a_mainnet_journal_over_the_testnet_path_fails_authentication() {
    let root = tempdir().unwrap();
    let store = ConfigStore::at_root(PathBuf::from(root.path()));
    let testnet_config = config_for(Network::Testnet);
    let mainnet_config = config_for(Network::Mainnet);

    drop(TransactionJournal::open(&store, &testnet_config, wallet()).unwrap());
    drop(TransactionJournal::open(&store, &mainnet_config, wallet()).unwrap());
    let testnet_path = store
        .journal_scoped(1439)
        .transaction_journal_path_for_test()
        .unwrap();
    let mainnet_path = store
        .journal_scoped(1776)
        .transaction_journal_path_for_test()
        .unwrap();
    std::fs::copy(&mainnet_path, &testnet_path).unwrap();

    let error = TransactionJournal::inspect_session(&store, &testnet_config)
        .expect_err("a Mainnet journal copied to the Testnet path must fail authentication");
    let message = format!("{error:#}");
    assert!(
        message.contains("authentication") || message.contains("credential-store"),
        "unexpected error: {message}"
    );
}

#[test]
fn per_run_approval_is_bound_to_network_and_network_change_epoch() {
    let mainnet = config_for(Network::Mainnet);
    let approval = PerRunPolicyApproval::for_config(&mainnet, wallet()).unwrap();
    assert!(approval.matches_config(&mainnet, wallet()).unwrap());

    let mut stale = mainnet.clone();
    stale.authorization_epoch = stale.authorization_epoch.saturating_add(1);
    assert!(
        !approval.matches_config(&stale, wallet()).unwrap(),
        "a prior network epoch must not authorize a later run"
    );

    let mut testnet = mainnet;
    testnet.network = Network::Testnet;
    assert!(
        !approval.matches_config(&testnet, wallet()).unwrap(),
        "a Mainnet approval must never match a Testnet policy"
    );
}

#[test]
fn switching_networks_through_init_style_selection_advances_the_epoch() {
    let mut config = config_for(Network::Mainnet);
    let approval = PerRunPolicyApproval::for_config(&config, wallet()).unwrap();
    assert!(config.change_network(Network::Testnet));
    assert!(config.change_network(Network::Mainnet));
    assert!(!approval.matches_config(&config, wallet()).unwrap());
    assert_eq!(config.authorization_epoch, 2);
}

#[test]
fn a_foreign_chain_approval_in_the_testnet_journal_is_dropped_fail_closed() {
    let root = tempdir().unwrap();
    let store = ConfigStore::at_root(PathBuf::from(root.path()));
    let testnet = config_for(Network::Testnet);
    let mainnet = config_for(Network::Mainnet);
    let mut journal = TransactionJournal::open(&store, &testnet, wallet()).unwrap();
    journal.state.per_run_policy_approval =
        Some(PerRunPolicyApproval::for_config(&mainnet, wallet()).unwrap());
    let journal_store = journal.store.clone();
    journal
        .authenticator
        .persist(&journal_store, &mut journal.state)
        .unwrap();
    drop(journal);

    let snapshot = TransactionJournal::inspect_session(&store, &testnet).unwrap();
    assert!(
        snapshot.per_run_policy_approval.is_none(),
        "a Mainnet approval in the Testnet journal must never remain usable"
    );
    let raw: serde_json::Value = serde_json::from_slice(
        &store
            .journal_scoped(Network::Testnet.chain_id())
            .read_transaction_journal()
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        raw.get("per_run_policy_approval").is_none(),
        "the authenticated migration must persist the removal"
    );
}

#[test]
fn per_run_policy_is_stored_only_in_its_chain_journal() {
    let root = tempdir().unwrap();
    let store = ConfigStore::at_root(PathBuf::from(root.path()));
    let testnet = config_for(Network::Testnet);
    let mainnet = config_for(Network::Mainnet);

    TransactionJournal::set_per_run_policy_approval(&store, &testnet, Some(wallet())).unwrap();
    let testnet_snapshot = TransactionJournal::inspect_session(&store, &testnet).unwrap();
    let mainnet_snapshot = TransactionJournal::inspect_session(&store, &mainnet).unwrap();
    assert!(testnet_snapshot.per_run_policy_approval.is_some());
    assert!(
        mainnet_snapshot.per_run_policy_approval.is_none(),
        "Testnet authorization must not appear in the Mainnet journal"
    );

    TransactionJournal::set_per_run_policy_approval(&store, &mainnet, Some(wallet())).unwrap();
    let approval = TransactionJournal::inspect_session(&store, &mainnet)
        .unwrap()
        .per_run_policy_approval
        .unwrap();
    assert_eq!(approval.network, Network::Mainnet);
    assert_eq!(approval.chain_id, 1776);
}

fn prepared_finalization(chain_id: u64) -> PreparedTransaction {
    let contract = Address::with_last_byte(0x51);
    PreparedTransaction {
        request: Eip1559Request {
            chain_id,
            nonce: 0,
            max_priority_fee_per_gas: U256::ZERO,
            max_fee_per_gas: U256::from(1_000_000_000_u64),
            gas_limit: 21_000,
            to: contract,
            value: U256::ZERO,
            data: Vec::new(),
        },
        tx_hash: B256::with_last_byte(0x41),
        intent: TransactionIntent {
            contract,
            node_id: 1,
            window_id: 1,
            action: TransactionAction::FinalizeWindow,
            proof: None,
            reward_destination: None,
            forwarding: None,
        },
        session_limit: U256::from(10_u64).pow(U256::from(18_u8)),
        minimum_reserve: U256::ZERO,
        confirmed_balance: U256::from(10_u64) * U256::from(10_u64).pow(U256::from(18_u8)),
        confirmations_required: 3,
    }
}

#[test]
fn mainnet_journal_refuses_a_testnet_chain_request_and_accepts_mainnet() {
    let root = tempdir().unwrap();
    let store = ConfigStore::at_root(PathBuf::from(root.path()));
    let config = config_for(Network::Mainnet);
    let mut journal = TransactionJournal::open(&store, &config, wallet()).unwrap();
    assert_eq!(journal.chain_id, 1776);

    let error = journal
        .prepare(prepared_finalization(1439))
        .expect_err("a Testnet-chain request must never be signed by a Mainnet journal");
    assert!(
        format!("{error:#}").contains("approved chain"),
        "unexpected error: {error:#}"
    );
    assert!(journal.state.pending_authorization.is_none());
    assert!(journal.state.entries.is_empty());

    journal
        .prepare(prepared_finalization(1776))
        .expect("the Mainnet request must bind to its own journal");
    assert_eq!(journal.state.entries.len(), 1);
    assert_eq!(journal.state.entries[0].chain_id, 1776);
}

#[test]
fn reward_payout_identity_includes_the_chain() {
    let contract = Address::with_last_byte(0x51);
    assert!(reward_payout_id(1776, contract, 1, wallet()).starts_with("1776:"));
    assert!(reward_payout_id(1439, contract, 1, wallet()).starts_with("1439:"));
    assert_ne!(
        reward_payout_id(1776, contract, 1, wallet()),
        reward_payout_id(1439, contract, 1, wallet())
    );
}

#[test]
fn an_unanchored_legacy_mainnet_journal_is_rejected_without_migration() {
    let root = tempdir().unwrap();
    let store = ConfigStore::at_root(PathBuf::from(root.path()));
    let config = config_for(Network::Mainnet);
    let scoped = store.journal_scoped(Network::Mainnet.chain_id());
    let journal_path = scoped.transaction_journal_path_for_test().unwrap();
    if let Some(parent) = journal_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let forged = serde_json::json!({
        "version": 8,
        "entries": [],
        "per_run_policy_approval": {
            "policy_version": 1,
            "network": "mainnet",
            "chain_id": Network::Mainnet.chain_id(),
            "wallet": format!("{:#x}", wallet()),
            "ceiling_wei": "1000000000000000000",
            "minimum_reserve_wei": "0"
        }
    });
    let forged_bytes = serde_json::to_vec_pretty(&forged).unwrap();
    scoped.write_transaction_journal(&forged_bytes).unwrap();

    let error = TransactionJournal::inspect_session(&store, &config)
        .expect_err("an unanchored legacy Mainnet journal must never be adopted");
    let message = format!("{error:#}");
    assert!(
        message.contains("legacy transaction journal") || message.contains("not accepted"),
        "unexpected error: {message}"
    );
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        forged_bytes,
        "a rejected legacy Mainnet journal must not be migrated or rewritten"
    );
    assert!(
        store.read_journal_anchor().unwrap().is_none(),
        "a rejected legacy Mainnet journal must not receive a new checkpoint"
    );
}

#[test]
fn an_unanchored_legacy_testnet_journal_still_migrates() {
    let root = tempdir().unwrap();
    let store = ConfigStore::at_root(PathBuf::from(root.path()));
    let config = config_for(Network::Testnet);
    let scoped = store.journal_scoped(Network::Testnet.chain_id());
    let journal_path = scoped.transaction_journal_path_for_test().unwrap();
    if let Some(parent) = journal_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let legacy = serde_json::json!({
        "version": 8,
        "entries": [],
        "per_run_policy_approval": {
            "policy_version": 1,
            "network": "testnet",
            "chain_id": Network::Testnet.chain_id(),
            "wallet": format!("{:#x}", wallet()),
            "ceiling_wei": "1000000000000000000",
            "minimum_reserve_wei": "100000000000000000"
        }
    });
    scoped
        .write_transaction_journal(&serde_json::to_vec_pretty(&legacy).unwrap())
        .unwrap();

    let snapshot = TransactionJournal::inspect_session(&store, &config)
        .expect("a legacy Testnet journal remains migratable");
    assert_eq!(
        snapshot.per_run_policy_approval,
        Some(PerRunPolicyApproval::for_config(&config, wallet()).unwrap())
    );
    assert!(
        store.read_journal_anchor().unwrap().is_some(),
        "a migrated Testnet journal must be anchored"
    );
}

#[test]
fn mainnet_release_version_and_default_channel_are_exact() {
    // The Mainnet release-preparation candidate is versioned separately from
    // the Testnet releases so it cannot reuse a Testnet tag or record.
    assert_eq!(env!("CARGO_PKG_VERSION"), "0.1.0-mainnet.6");
    // A new installation must not silently start on Mainnet. Mainnet requires
    // an explicit `--network mainnet` or `astatine init` selection.
    assert_eq!(AppConfig::default().network, Network::Testnet);
    assert_eq!(Network::Mainnet.chain_id(), 1776);
    assert_eq!(Network::Testnet.chain_id(), 1439);
}

#[test]
fn mainnet_release_pins_the_audited_identities() {
    let manifest = DeploymentManifest::load(Network::Mainnet).unwrap();
    assert_eq!(manifest.chain_id, 1776);
    assert_eq!(manifest.submission_fee_wei, Some(3_000_000_000_000_000));
    let mining = manifest.miner_config.as_ref().unwrap();
    assert_eq!(mining.initial_reward_base_units, "1000000000");
    assert_eq!(mining.retarget_interval, 120);
    assert_eq!(mining.window_secs, 180);
    let coordinator = manifest.genesis_coordinator.as_ref().unwrap();
    assert_eq!(
        coordinator.address.to_lowercase(),
        "0x38eb92f63e0de9495c8c9b17f8f8e46525647e7b"
    );
    assert_eq!(manifest.nodes.len(), 9);
    assert_eq!(
        manifest
            .nodes
            .iter()
            .map(|node| node.id)
            .collect::<Vec<_>>(),
        (1..=9).collect::<Vec<_>>()
    );
}
