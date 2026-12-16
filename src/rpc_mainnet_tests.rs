//! Mainnet signing-permission tests for the RPC deployment verification gate.

use super::*;
use crate::cli::Network;

fn local_client() -> NetworkClient {
    NetworkClient::local_test_client(
        "http://127.0.0.1:1",
        Address::with_last_byte(0x51),
        B256::with_last_byte(0x11),
        Address::with_last_byte(0x61),
        B256::with_last_byte(0x22),
        9,
    )
    .unwrap()
}

#[test]
fn broadcast_permission_comes_from_verification_not_the_network_name() {
    let mut client = local_client();
    assert_eq!(client.manifest.network, Network::Testnet);
    assert!(client.can_broadcast());

    // The same verified deployment pinned as Mainnet remains broadcastable.
    client.manifest.network = Network::Mainnet;
    client.manifest.chain_id = Network::Mainnet.chain_id();
    assert!(client.can_broadcast());

    // Removing any independent verification removes permission, regardless of
    // the network label.
    client.verification.token_verified = false;
    assert!(!client.can_broadcast());
    client.verification.token_verified = true;
    client.verification.coordinator.abi_verified = false;
    assert!(!client.can_broadcast());
    client.verification.coordinator.abi_verified = true;
    client.manifest.mining_enabled = false;
    assert!(!client.can_broadcast());
}

#[test]
fn a_failed_or_missing_node_pin_blocks_signing() {
    let mut client = local_client();
    assert!(client.all_manifest_nodes_verified());
    client.verification.nodes.get_mut(&1).unwrap().abi_verified = false;
    assert!(!client.all_manifest_nodes_verified());
    assert!(!client.can_broadcast());

    let mut client = local_client();
    client.manifest.nodes.push(NodePin {
        id: 2,
        address: format!("{:#x}", Address::with_last_byte(0x52)),
        runtime_code_hash: format!("{:#x}", B256::with_last_byte(0x33)),
        deployment_tx_hash: format!("{:#x}", B256::with_last_byte(0x34)),
        deployment_block_number: 1,
    });
    assert!(
        !client.can_broadcast(),
        "a node without a verified status must block signing"
    );
}

#[test]
fn a_manifest_without_a_fee_or_token_cannot_authorize_signing() {
    let mut client = local_client();
    client.manifest.submission_fee_wei = None;
    assert!(!client.can_broadcast());
    client.manifest.submission_fee_wei = Some(3_000_000_000_000_000);
    client.manifest.ast_token = None;
    assert!(!client.can_broadcast());
}

#[tokio::test]
async fn mainnet_token_pin_rejects_nonzero_owner_before_rpc() {
    let mut client = local_client();
    client.manifest.network = Network::Mainnet;
    client.manifest.chain_id = Network::Mainnet.chain_id();
    let endpoint = client.endpoints[0].clone();
    let token = client.manifest.ast_token.as_ref().unwrap().clone();
    let error = client
        .verify_token_pin(&endpoint, 1, &token)
        .await
        .expect_err("Mainnet token pin must reject a nonzero expected owner");
    assert!(
        format!("{error:#}").contains("must be zero after renunciation"),
        "unexpected error: {error:#}"
    );
}

#[tokio::test]
async fn zero_owner_pin_is_rejected_for_a_non_audited_token_before_rpc() {
    let mut client = local_client();
    client.manifest.network = Network::Mainnet;
    client.manifest.chain_id = Network::Mainnet.chain_id();
    let endpoint = client.endpoints[0].clone();
    let token = client.manifest.ast_token.as_mut().unwrap();
    token.owner = format!("{:#x}", Address::ZERO);
    let token = token.clone();
    let error = client
        .verify_token_pin(&endpoint, 1, &token)
        .await
        .expect_err(
            "zero owner must be rejected for a token other than the audited Mainnet AST token",
        );
    assert!(
        format!("{error:#}").contains("only for the exact audited Mainnet AST token"),
        "unexpected error: {error:#}"
    );
}
