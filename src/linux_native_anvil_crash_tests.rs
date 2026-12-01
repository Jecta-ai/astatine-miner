// Included only by transaction::tests on Linux. This extends the native
// Secret Service + pinned local Anvil crash harness without adding any
// production configuration or RPC behavior.
use subtle::ConstantTimeEq;

const NATIVE_ANVIL_STAGE_ENV: &str = "ASTATINE_NATIVE_ANVIL_STAGE";
const NATIVE_ANVIL_RECOVERY_CHILD_TEST: &str =
    "transaction::tests::linux_native_provider_anvil_recovery_probe";
const NATIVE_ANVIL_ZERO_TIP_FINALIZATION_STAGE: &str = "zero-tip-finalization-after-prepare";
const NATIVE_ANVIL_ZERO_TIP_FINALIZATION_WORKER_TEST: &str =
    "transaction::tests::linux_native_provider_anvil_zero_tip_finalization_worker";
const NATIVE_ANVIL_ZERO_TIP_FINALIZATION_RECOVERY_TEST: &str =
    "transaction::tests::linux_native_provider_anvil_zero_tip_finalization_recovery";
const NATIVE_ANVIL_ZERO_TIP_FINALIZATION_RESUME_TEST: &str =
    "transaction::tests::linux_native_provider_anvil_zero_tip_finalization_resume";
const NATIVE_ANVIL_PARENT_READY_TIMEOUT: Duration = Duration::from_secs(60);
const NATIVE_ANVIL_PARENT_CHECK_BUDGET: Duration = Duration::from_secs(60);
const NATIVE_ANVIL_PARENT_RPC_TIMEOUT: Duration = Duration::from_secs(10);
const NATIVE_ANVIL_WORKER_RPC_TIMEOUT: Duration = Duration::from_secs(180);
const NATIVE_ANVIL_WORKER_BROADCAST_WAIT: Duration = Duration::from_secs(240);
const NATIVE_ANVIL_ACK_GATE_PROBE_DELAY: Duration = Duration::from_secs(9);

#[derive(Clone, Copy)]
struct NativeAnvilCrashTestSetup<'a> {
    rpc: &'a reqwest::Client,
    direct_endpoint: &'a str,
    deployment_wallet: Address,
    token: Address,
    token_decimals: u8,
    allocation: U256,
    reward: U256,
    miner_bytecode: &'a [u8],
}

struct NativeAnvilCrashTestContext<'a> {
    setup: NativeAnvilCrashTestSetup<'a>,
    rpc_boundary: &'a AnvilRpcBoundary,
}

async fn exercise_native_anvil_prepare_and_unacknowledged_sigkill_cases(
    context: NativeAnvilCrashTestContext<'_>,
) {
    let NativeAnvilCrashTestContext {
        setup,
        rpc_boundary,
    } = context;
    let NativeAnvilCrashTestSetup {
        rpc,
        direct_endpoint,
        token,
        ..
    } = setup;
    let raw_sends_before_cases = rpc_boundary.raw_send_count();
    rpc_request_local(
        rpc,
        direct_endpoint,
        "anvil_setAutomine",
        serde_json::json!([true]),
    )
    .await
    .expect("enable automining while creating isolated crash-test contracts");

    let prepared_miner =
        deploy_native_crash_test_miner(&setup, B256::with_last_byte(0x7b), 3_600).await;
    run_native_anvil_sigkill_case(
        direct_endpoint,
        &rpc_boundary.endpoint,
        rpc_boundary,
        prepared_miner,
        token,
        "after-prepare",
    )
    .await;

    let unacknowledged_miner =
        deploy_native_crash_test_miner(&setup, B256::with_last_byte(0x7c), 3_600).await;
    rpc_request_local(
        rpc,
        direct_endpoint,
        "anvil_setAutomine",
        serde_json::json!([false]),
    )
    .await
    .expect("disable automining before the unacknowledged-broadcast crash boundary");
    run_native_anvil_sigkill_case(
        direct_endpoint,
        &rpc_boundary.endpoint,
        rpc_boundary,
        unacknowledged_miner,
        token,
        "await-broadcast-ack",
    )
    .await;

    rpc_boundary.assert_healthy();
    assert_eq!(
        rpc_boundary.raw_send_count(),
        raw_sends_before_cases + 1,
        "prepare-only recovery sends nothing and the gated broadcast crosses the local boundary once"
    );
}

async fn exercise_native_anvil_zero_tip_finalization_restart_case(
    context: NativeAnvilCrashTestContext<'_>,
) {
    use std::os::unix::process::ExitStatusExt;

    let NativeAnvilCrashTestContext {
        setup,
        rpc_boundary,
    } = context;
    let NativeAnvilCrashTestSetup {
        rpc,
        direct_endpoint,
        token,
        ..
    } = setup;
    let signer = recovery_signer();
    let wallet = signer_address(&signer);
    let raw_sends_before = rpc_boundary.raw_send_count();
    let captured_before = rpc_boundary.captured_raw_sends().len();

    rpc_request_local(
        rpc,
        direct_endpoint,
        "anvil_setAutomine",
        serde_json::json!([true]),
    )
    .await
    .expect("enable automining while preparing the zero-tip finalization case");
    let miner = deploy_native_crash_test_miner(&setup, B256::with_last_byte(0x7d), 60).await;

    // Earlier crash cases can leave a pending transaction in Anvil's txpool.
    // Mine it so the journaled finalization owns the wallet's next canonical
    // nonce, which is required by the replay guard under test.
    rpc_request_local(rpc, direct_endpoint, "evm_mine", serde_json::json!([]))
        .await
        .expect("mine any transaction left pending by earlier crash cases");
    for _ in 0..200 {
        if local_pending_nonce(rpc, direct_endpoint, wallet).await
            == local_confirmed_nonce(rpc, direct_endpoint, wallet).await
        {
            break;
        }
        rpc_request_local(rpc, direct_endpoint, "evm_mine", serde_json::json!([]))
            .await
            .expect("mine a pending transaction before the finalization crash case");
        sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        local_pending_nonce(rpc, direct_endpoint, wallet).await,
        local_confirmed_nonce(rpc, direct_endpoint, wallet).await,
        "the finalization crash case must start without a pending nonce gap"
    );

    rpc_request_local(
        rpc,
        direct_endpoint,
        "evm_increaseTime",
        serde_json::json!([120]),
    )
    .await
    .expect("expire the synthetic finalization window");
    rpc_request_local(rpc, direct_endpoint, "evm_mine", serde_json::json!([]))
        .await
        .expect("mine the expired synthetic finalization window");

    let network = NetworkClient::local_test_client(
        direct_endpoint,
        miner,
        local_code_hash(rpc, direct_endpoint, miner).await,
        token,
        local_code_hash(rpc, direct_endpoint, token).await,
        9,
    )
    .expect("construct the direct local finalization network client");
    let finalizable = wait_for_native_finalizable_window(&network, wallet).await;
    let window_id = finalizable.work.window_id;
    assert!(
        finalizable.finalizable && !finalizable.eligible,
        "the synthetic node must be permissionlessly finalizable before the crash"
    );

    rpc_request_local(
        rpc,
        direct_endpoint,
        "anvil_setAutomine",
        serde_json::json!([false]),
    )
    .await
    .expect("disable automining before the finalization crash case");
    let nonce_before = local_pending_nonce(rpc, direct_endpoint, wallet).await;
    assert_eq!(
        nonce_before,
        local_confirmed_nonce(rpc, direct_endpoint, wallet).await,
        "the finalization must target the wallet's next canonical nonce"
    );

    // The isolated RPC boundary answers the fee quote with a zero priority fee
    // for this case, so the production signing path journals a zero-tip
    // transaction whose exact bytes can be reconstructed after restart.
    rpc_boundary.force_zero_priority_fee();

    let root = tempdir().expect("create a private zero-tip finalization crash-test root");
    let store = ConfigStore::at_root_with_native_journal_anchor_for_test(
        root.path().to_path_buf(),
    )
    .expect("open the isolated native checkpoint for the zero-tip finalization case");
    let _anchor_cleanup = NativeJournalAnchorCleanup(store.clone());
    let config = AppConfig {
        wallet_address: Some(format!("{wallet:#x}")),
        per_session_spending_limit_inj: "1".to_owned(),
        transaction_confirmations: 1,
        ..AppConfig::default()
    };
    store
        .save(&config)
        .expect("save the synthetic local finalization test configuration");
    drop(
        TransactionJournal::open(&store, &config, wallet)
            .expect("create the authenticated finalization test journal"),
    );

    let ready = root
        .path()
        .join("native-anvil-zero-tip-finalization.ready");
    let mut worker =
        spawn_native_anvil_zero_tip_finalization_worker(root.path(), &rpc_boundary.endpoint, miner, token, &ready);
    let ready_deadline = Instant::now() + NATIVE_ANVIL_PARENT_READY_TIMEOUT;
    while !ready.exists() {
        if let Some(status) = worker
            .0
            .try_wait()
            .expect("inspect zero-tip finalization worker state")
        {
            let output = worker
                .wait_with_output()
                .expect("collect early zero-tip finalization worker output");
            panic!(
                "zero-tip finalization worker exited before the Prepared boundary ({status}): stdout={:?} stderr={:?}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        if Instant::now() >= ready_deadline {
            let _ = worker.0.kill();
            let output = worker
                .wait_with_output()
                .expect("collect timed-out zero-tip finalization worker output");
            panic!(
                "zero-tip finalization worker did not reach the Prepared boundary: stdout={:?} stderr={:?}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let journal_before_kill = store
        .read_transaction_journal()
        .expect("read the durable zero-tip finalization journal")
        .expect("zero-tip finalization journal exists");
    let state_before_kill: super::JournalState =
        serde_json::from_slice(&journal_before_kill).expect("decode the zero-tip finalization journal");
    assert_eq!(
        state_before_kill.entries.len(),
        1,
        "the zero-tip finalization case must create exactly one authorization"
    );
    let prepared = &state_before_kill.entries[0];
    assert_eq!(prepared.action, TransactionAction::FinalizeWindow);
    assert_eq!(prepared.status, TransactionStatus::Prepared);
    assert_eq!(prepared.window_id, window_id);
    assert_eq!(prepared.nonce, nonce_before);
    let transaction_hash = entry_hash(prepared).expect("prepared finalization has a transaction hash");
    let maximum_exposure = parse_decimal_wei(&prepared.maximum_exposure_wei)
        .expect("prepared finalization has a valid maximum exposure");
    assert!(maximum_exposure > U256::ZERO);
    let active_session = state_before_kill
        .active_session
        .as_ref()
        .expect("prepared finalization retains its authorized session");
    assert_eq!(
        state_before_kill
            .entries
            .iter()
            .filter(|entry| entry.session_id == active_session.id)
            .count(),
        1,
        "the test session must authorize only the finalization transaction"
    );
    let authorized_before_kill = parse_decimal_wei(
        active_session
            .authorized_exposure_wei
            .as_deref()
            .expect("active session records cumulative authorization"),
    )
    .expect("cumulative authorization is a valid wei amount");
    assert_eq!(authorized_before_kill, maximum_exposure);
    let checkpoint_before_kill = store
        .read_journal_anchor()
        .expect("read the native checkpoint before process termination")
        .expect("the zero-tip finalization case has an OS credential-store checkpoint");
    let checkpoint_revision = u64::from_be_bytes(
        checkpoint_before_kill[4..12]
            .try_into()
            .expect("native checkpoint revision has its encoded width"),
    );
    assert_eq!(
        state_before_kill.integrity.as_ref().unwrap().revision,
        checkpoint_revision,
        "the journal and native checkpoint must authenticate the same durable revision"
    );
    println!(
        "zero-tip-finalization: prepared window={window_id} nonce={nonce_before} hash={transaction_hash:#x} max_exposure_wei={maximum_exposure} authorized_wei={authorized_before_kill} raw_sends={}",
        rpc_boundary.raw_send_count()
    );

    assert_eq!(
        rpc_boundary.raw_send_count(),
        raw_sends_before,
        "the Prepared crash point must precede every finalization raw send"
    );
    assert_eq!(
        local_pending_nonce(rpc, direct_endpoint, wallet).await,
        nonce_before,
        "the prepared-only finalization must not consume an Anvil nonce"
    );
    let known = rpc_request_local(
        rpc,
        direct_endpoint,
        "eth_getTransactionByHash",
        serde_json::json!([format!("{transaction_hash:#x}")]),
    )
    .await
    .expect("query the local Anvil for a never-broadcast finalization");
    assert!(
        known.is_null(),
        "the prepared-only finalization must not be visible to Anvil"
    );
    let receipt = rpc_request_local(
        rpc,
        direct_endpoint,
        "eth_getTransactionReceipt",
        serde_json::json!([format!("{transaction_hash:#x}")]),
    )
    .await
    .expect("query the local Anvil for a never-broadcast finalization receipt");
    assert!(
        receipt.is_null(),
        "the prepared-only finalization must not have a receipt"
    );

    assert!(
        worker
            .0
            .try_wait()
            .expect("recheck zero-tip finalization worker liveness")
            .is_none(),
        "the finalization worker must still be alive immediately before SIGKILL"
    );
    assert_eq!(
        unsafe { libc::kill(worker.0.id() as libc::pid_t, libc::SIGKILL) },
        0,
        "SIGKILL the zero-tip finalization worker: {}",
        std::io::Error::last_os_error()
    );
    let worker_output = worker
        .wait_with_output()
        .expect("collect SIGKILLed zero-tip finalization worker output");
    assert_eq!(
        worker_output.status.signal(),
        Some(libc::SIGKILL),
        "the zero-tip finalization worker must be terminated by SIGKILL"
    );
    assert_eq!(
        store.read_transaction_journal().unwrap().unwrap(),
        journal_before_kill,
        "SIGKILL must leave the exact authenticated Prepared finalization bytes intact"
    );
    let checkpoint_after_kill = store.read_journal_anchor().unwrap().unwrap();
    assert!(
        bool::from(
            checkpoint_after_kill
                .as_slice()
                .ct_eq(checkpoint_before_kill.as_slice())
        ),
        "SIGKILL must leave the native Secret Service checkpoint intact"
    );

    let recovery = spawn_native_anvil_zero_tip_finalization_recovery(
        root.path(),
        &rpc_boundary.endpoint,
        miner,
        token,
    );
    let recovery_output = wait_bounded_test_child(recovery, Duration::from_secs(90));
    let stdout = String::from_utf8_lossy(&recovery_output.stdout);
    let stderr = String::from_utf8_lossy(&recovery_output.stderr);
    assert!(
        recovery_output.status.success(),
        "fresh-process zero-tip finalization recovery failed: stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(
        stdout.contains("test result: ok. 1 passed")
            || stderr.contains("test result: ok. 1 passed"),
        "recovery child did not report exactly one passing test: stdout={stdout:?} stderr={stderr:?}"
    );

    let journal_after_recovery = store
        .read_transaction_journal()
        .expect("read the journal after zero-tip finalization recovery")
        .expect("the journal remains present after recovery");
    let recovered_state: super::JournalState =
        serde_json::from_slice(&journal_after_recovery).expect("decode the recovered finalization journal");
    assert_eq!(
        recovered_state.entries.len(),
        1,
        "replay and settlement must not create a duplicate authorization"
    );
    let settled = &recovered_state.entries[0];
    assert_eq!(settled.transaction_hash, format!("{transaction_hash:#x}"));
    assert_eq!(settled.nonce, nonce_before);
    assert_eq!(settled.status, TransactionStatus::MinedSuccess);
    assert_eq!(settled.receipt_status, Some(true));
    let settled_transaction = rpc_request_local(
        rpc,
        direct_endpoint,
        "eth_getTransactionByHash",
        serde_json::json!([format!("{transaction_hash:#x}")]),
    )
    .await
    .expect("read the settled finalization transaction");
    assert_eq!(
        settled_transaction["hash"].as_str(),
        Some(format!("{transaction_hash:#x}").as_str())
    );
    assert_eq!(
        settled_transaction["maxPriorityFeePerGas"].as_str(),
        Some("0x0"),
        "the journaled finalization must have been signed with a zero priority fee"
    );
    assert!(settled.receipt_block.is_some());
    assert_eq!(
        parse_decimal_wei(
            recovered_state
                .active_session
                .as_ref()
                .unwrap()
                .authorized_exposure_wei
                .as_deref()
                .unwrap()
        )
        .unwrap(),
        authorized_before_kill,
        "replay and settlement must not refund or duplicate the session authorization"
    );
    assert_eq!(
        rpc_boundary.raw_send_count(),
        raw_sends_before + 1,
        "the fresh process must broadcast the journaled finalization exactly once"
    );
    let captured_after_recovery = rpc_boundary.captured_raw_sends();
    assert_eq!(
        captured_after_recovery.len(),
        captured_before + 1,
        "exactly one raw finalization transaction may cross the boundary"
    );
    assert_eq!(
        keccak256(&captured_after_recovery[captured_before]),
        transaction_hash,
        "the replayed raw bytes must hash to the journaled transaction hash"
    );
    assert_eq!(
        local_pending_nonce(rpc, direct_endpoint, wallet).await,
        nonce_before + 1,
        "the settled finalization must consume exactly one nonce"
    );
    let advanced = wait_for_native_window_after(&network, wallet, window_id).await;
    println!(
        "zero-tip-finalization: replayed-and-settled hash={transaction_hash:#x} nonce={nonce_before} captured_raw_hash={:#x} authorized_wei={authorized_before_kill} raw_sends={}",
        keccak256(&captured_after_recovery[captured_before]),
        rpc_boundary.raw_send_count()
    );
    assert!(
        advanced.work.window_id > window_id,
        "settlement must advance the node past the finalization window"
    );

    let resume = spawn_native_anvil_zero_tip_finalization_resume(
        root.path(),
        &rpc_boundary.endpoint,
        miner,
        token,
    );
    let resume_output = wait_bounded_test_child(resume, Duration::from_secs(90));
    let stdout = String::from_utf8_lossy(&resume_output.stdout);
    let stderr = String::from_utf8_lossy(&resume_output.stderr);
    assert!(
        resume_output.status.success(),
        "fresh-process finalization resumption failed: stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(
        stdout.contains("test result: ok. 1 passed")
            || stderr.contains("test result: ok. 1 passed"),
        "resumption child did not report exactly one passing test: stdout={stdout:?} stderr={stderr:?}"
    );

    let journal_after_resume = store
        .read_transaction_journal()
        .expect("read the journal after finalization resumption")
        .expect("the journal remains present after resumption");
    let resumed_state: super::JournalState =
        serde_json::from_slice(&journal_after_resume).expect("decode the resumed finalization journal");
    assert_eq!(
        resumed_state.entries.len(),
        2,
        "resumption must authorize one new finalization without duplicating the settled one"
    );
    let first = resumed_state
        .entries
        .iter()
        .find(|entry| entry.transaction_hash == format!("{transaction_hash:#x}"))
        .expect("the settled finalization remains journaled");
    assert_eq!(first.status, TransactionStatus::MinedSuccess);
    let second = resumed_state
        .entries
        .iter()
        .find(|entry| entry.transaction_hash != format!("{transaction_hash:#x}"))
        .expect("resumption must journal the next finalization");
    assert_eq!(second.action, TransactionAction::FinalizeWindow);
    assert_eq!(second.nonce, nonce_before + 1);
    assert_eq!(second.status, TransactionStatus::Broadcast);
    let second_hash = entry_hash(second).expect("resumed finalization has a transaction hash");
    assert_ne!(second_hash, transaction_hash);
    let captured_after_resume = rpc_boundary.captured_raw_sends();
    assert_eq!(
        captured_after_resume.len(),
        captured_before + 2,
        "the resumed finalization must cross the boundary exactly once"
    );
    assert_eq!(
        keccak256(&captured_after_resume[captured_before + 1]),
        second_hash,
        "the resumed finalization must broadcast its own journaled bytes"
    );
    assert_eq!(
        rpc_boundary.raw_send_count(),
        raw_sends_before + 2,
        "the crash, replay, settlement, and resumption must issue exactly two raw sends"
    );
    println!(
        "zero-tip-finalization: resumed window={} hash={second_hash:#x} nonce={} authorized_wei={} raw_sends={}",
        second.window_id,
        second.nonce,
        parse_decimal_wei(
            resumed_state
                .active_session
                .as_ref()
                .unwrap()
                .authorized_exposure_wei
                .as_deref()
                .unwrap()
        )
        .unwrap(),
        rpc_boundary.raw_send_count()
    );
    let second_exposure = parse_decimal_wei(&second.maximum_exposure_wei).unwrap();
    assert_eq!(
        parse_decimal_wei(
            resumed_state
                .active_session
                .as_ref()
                .unwrap()
                .authorized_exposure_wei
                .as_deref()
                .unwrap()
        )
        .unwrap(),
        authorized_before_kill + second_exposure,
        "resumption must charge the new intent exactly once without reusing the settled authorization"
    );
    assert_eq!(
        local_pending_nonce(rpc, direct_endpoint, wallet).await,
        nonce_before + 2,
        "the resumed finalization must consume exactly one additional nonce"
    );
    rpc_boundary.assert_healthy();
}

async fn wait_for_native_finalizable_window(
    network: &NetworkClient,
    wallet: Address,
) -> crate::rpc::NodeState {
    let mut last = None;
    for _ in 0..400 {
        if let Ok(snapshot) = network.snapshot(Some(wallet)).await
            && let Some(state) = snapshot
                .nodes
                .iter()
                .find(|node| node.id == 1)
                .and_then(|node| node.state.clone())
        {
            if state.finalizable && !state.mining_paused {
                return state;
            }
            last = Some(state);
        }
        sleep(Duration::from_millis(25)).await;
    }
    panic!("synthetic node never became permissionlessly finalizable: {last:?}");
}

async fn wait_for_native_window_after(
    network: &NetworkClient,
    wallet: Address,
    previous_window: u64,
) -> crate::rpc::NodeState {
    let mut last = None;
    for _ in 0..400 {
        if let Ok(snapshot) = network.snapshot(Some(wallet)).await
            && let Some(state) = snapshot
                .nodes
                .iter()
                .find(|node| node.id == 1)
                .and_then(|node| node.state.clone())
        {
            if state.work.window_id > previous_window {
                return state;
            }
            last = Some(state);
        }
        sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "synthetic node never advanced past finalization window {previous_window}: {last:?}"
    );
}

async fn deploy_native_crash_test_miner(
    setup: &NativeAnvilCrashTestSetup<'_>,
    genesis_seed: B256,
    window_secs: u64,
) -> Address {
    let NativeAnvilCrashTestSetup {
        rpc,
        direct_endpoint: endpoint,
        deployment_wallet,
        token,
        token_decimals,
        allocation,
        reward,
        miner_bytecode,
    } = *setup;
    send_unlocked(
        rpc,
        endpoint,
        deployment_wallet,
        Some(token),
        &LocalMockAST::mintCall {
            account: deployment_wallet,
            amount: allocation,
        }
        .abi_encode(),
        U256::ZERO,
    )
    .await;
    let miner = deploy_local_miner(LocalMinerDeployment {
        client: rpc,
        endpoint,
        deployment_wallet,
        token,
        token_decimals,
        allocation,
        reward,
        miner_bytecode,
        initial_target: U256::MAX,
        retarget_interval: 3,
        window_secs,
    })
    .await;
    send_unlocked(
        rpc,
        endpoint,
        deployment_wallet,
        Some(token),
        &LocalMockAST::approveCall {
            spender: miner,
            amount: allocation,
        }
        .abi_encode(),
        U256::ZERO,
    )
    .await;
    send_unlocked(
        rpc,
        endpoint,
        deployment_wallet,
        Some(miner),
        &LocalAstatineMiner::fundASTCall { amount: allocation }.abi_encode(),
        U256::ZERO,
    )
    .await;
    send_unlocked(
        rpc,
        endpoint,
        deployment_wallet,
        Some(miner),
        &LocalAstatineMiner::activateGenesisCall {
            initialSeed: genesis_seed,
        }
        .abi_encode(),
        U256::ZERO,
    )
    .await;
    miner
}

async fn run_native_anvil_sigkill_case(
    direct_endpoint: &str,
    worker_endpoint: &str,
    rpc_boundary: &AnvilRpcBoundary,
    miner: Address,
    token: Address,
    stage: &str,
) {
    use std::os::unix::process::ExitStatusExt;

    assert!(matches!(stage, "after-prepare" | "await-broadcast-ack"));
    assert!(
        NATIVE_ANVIL_WORKER_RPC_TIMEOUT
            > NATIVE_ANVIL_PARENT_READY_TIMEOUT + NATIVE_ANVIL_PARENT_CHECK_BUDGET,
        "worker HTTP timeout must exceed the complete bounded parent ready/check/kill interval"
    );
    assert!(
        NATIVE_ANVIL_WORKER_BROADCAST_WAIT > NATIVE_ANVIL_WORKER_RPC_TIMEOUT,
        "the worker's transaction-level wait must not expire before its HTTP request timeout"
    );
    let root = tempdir().expect("create a private native-checkpoint crash-test root");
    let store = ConfigStore::at_root_with_native_journal_anchor_for_test(root.path().to_path_buf())
        .expect("open the isolated native checkpoint for the crash-test stage");
    let _anchor_cleanup = NativeJournalAnchorCleanup(store.clone());
    let parent_rpc = local_rpc_client_with_timeout(NATIVE_ANVIL_PARENT_RPC_TIMEOUT);
    let signer = recovery_signer();
    let wallet = signer_address(&signer);
    let config = AppConfig {
        wallet_address: Some(format!("{wallet:#x}")),
        per_session_spending_limit_inj: "1".to_owned(),
        transaction_confirmations: 1,
        ..AppConfig::default()
    };
    store
        .save(&config)
        .expect("save the synthetic local test configuration");
    drop(
        TransactionJournal::open(&store, &config, wallet)
            .expect("create the authenticated native-checkpoint test journal"),
    );
    assert!(
        store
            .read_journal_anchor()
            .expect("read the native checkpoint directly")
            .is_some(),
        "the process scenario must use the actual isolated Secret Service checkpoint"
    );

    let nonce_before = local_pending_nonce(&parent_rpc, direct_endpoint, wallet).await;
    let raw_sends_before = rpc_boundary.raw_send_count();
    if stage == "await-broadcast-ack" {
        rpc_boundary.hold_next_raw_send_acknowledgement();
    }
    let ready = root.path().join(format!("native-anvil-{stage}.ready"));
    let parent_crash_started_at = Instant::now();
    let mut worker =
        spawn_native_anvil_worker(root.path(), worker_endpoint, miner, token, &ready, stage);

    let ready_deadline = parent_crash_started_at + NATIVE_ANVIL_PARENT_READY_TIMEOUT;
    loop {
        let reached = if stage == "after-prepare" {
            ready.exists()
        } else {
            rpc_boundary.raw_send_acknowledgement_is_held()
        };
        if reached {
            break;
        }
        if let Some(status) = worker.0.try_wait().expect("inspect worker process state") {
            let output = worker
                .wait_with_output()
                .expect("collect early worker process output");
            panic!(
                "native Anvil worker exited before {stage} ({status}): stdout={:?} stderr={:?}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        if Instant::now() >= ready_deadline {
            let _ = worker.0.kill();
            let output = worker
                .wait_with_output()
                .expect("collect timed-out worker process output");
            panic!(
                "native Anvil worker did not reach {stage}: stdout={:?} stderr={:?}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let post_signal_deadline = Instant::now() + NATIVE_ANVIL_PARENT_CHECK_BUDGET;
    let parent_crash_deadline = parent_crash_started_at
        + NATIVE_ANVIL_PARENT_READY_TIMEOUT
        + NATIVE_ANVIL_PARENT_CHECK_BUDGET;
    assert!(
        worker
            .0
            .try_wait()
            .expect("check worker before SIGKILL")
            .is_none(),
        "the native transaction worker must still be alive at the selected crash point"
    );

    let journal_before_kill = store
        .read_transaction_journal()
        .expect("read the durable prepared journal")
        .expect("prepared transaction journal exists");
    let state_before_kill: super::JournalState =
        serde_json::from_slice(&journal_before_kill).expect("decode durable journal state");
    assert_eq!(state_before_kill.entries.len(), 1);
    let prepared = &state_before_kill.entries[0];
    assert_eq!(prepared.action, TransactionAction::SubmitProof);
    assert_eq!(prepared.status, TransactionStatus::Prepared);
    assert_eq!(prepared.nonce, nonce_before);
    let transaction_hash = entry_hash(prepared).expect("prepared entry has a transaction hash");
    let maximum_exposure = parse_decimal_wei(&prepared.maximum_exposure_wei)
        .expect("prepared transaction has a valid maximum exposure");
    assert!(maximum_exposure > U256::ZERO);
    let active_session = state_before_kill
        .active_session
        .as_ref()
        .expect("prepared transaction retains its authorized session");
    assert_eq!(
        parse_decimal_wei(&active_session.limit_wei).unwrap(),
        parse_inj_wei("1").unwrap(),
        "the transaction retains the original one-INJ consent limit"
    );
    assert!(!active_session.closed);
    let authorized_before_kill = parse_decimal_wei(
        active_session
            .authorized_exposure_wei
            .as_deref()
            .expect("active session records cumulative authorization"),
    )
    .expect("cumulative authorization is a valid wei amount");
    assert_eq!(authorized_before_kill, maximum_exposure);
    assert!(
        authorized_before_kill <= parse_inj_wei(&config.per_session_spending_limit_inj).unwrap(),
        "durable authorization remains within the original one-INJ consent cap"
    );
    let checkpoint_before_kill = store
        .read_journal_anchor()
        .expect("read the native checkpoint before process termination")
        .expect("the process-kill case has an OS credential-store checkpoint");
    let checkpoint_revision = u64::from_be_bytes(
        checkpoint_before_kill[4..12]
            .try_into()
            .expect("native checkpoint revision has its encoded width"),
    );
    assert_eq!(
        state_before_kill.integrity.as_ref().unwrap().revision,
        checkpoint_revision,
        "the journal and native checkpoint must authenticate the same durable revision"
    );

    if stage == "after-prepare" {
        assert_eq!(rpc_boundary.raw_send_count(), raw_sends_before);
        assert_eq!(
            local_pending_nonce(&parent_rpc, direct_endpoint, wallet).await,
            nonce_before,
            "the prepared-only crash point must precede any Anvil transaction submission"
        );
        let unknown = rpc_request_local(
            &parent_rpc,
            direct_endpoint,
            "eth_getTransactionByHash",
            serde_json::json!([format!("{transaction_hash:#x}")]),
        )
        .await
        .expect("query the local Anvil for a never-broadcast prepared transaction");
        assert!(
            unknown.is_null(),
            "prepared-only transaction must not be on Anvil"
        );
    } else {
        assert!(rpc_boundary.raw_send_acknowledgement_is_held());
        assert_eq!(
            rpc_boundary.raw_send_count(),
            raw_sends_before + 1,
            "the initial raw transaction must reach Anvil exactly once before acknowledgement"
        );
        // The proxy sets this gate only after Anvil returned the raw-send
        // response, while withholding that response from the worker. The fresh
        // recovery child verifies transaction visibility, receipt absence, and
        // pending nonce after SIGKILL.

        // Deliberately keep the acknowledgement withheld longer than the
        // default 8-second RPC timeout. The test-specific worker client must
        // remain pending until the parent completes its bounded checks.
        let probe_deadline = Instant::now() + NATIVE_ANVIL_ACK_GATE_PROBE_DELAY;
        while Instant::now() < probe_deadline {
            assert!(
                rpc_boundary.raw_send_acknowledgement_is_held(),
                "the proxy must continue withholding the initial broadcast acknowledgement"
            );
            assert!(
                worker
                    .0
                    .try_wait()
                    .expect("check worker during the extended acknowledgement hold")
                    .is_none(),
                "worker must remain alive beyond the default RPC timeout while its acknowledgement is held"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    assert!(
        Instant::now() < post_signal_deadline && Instant::now() < parent_crash_deadline,
        "parent ready/check/kill work must stay within its explicit bounded interval"
    );
    if stage == "await-broadcast-ack" {
        assert!(
            rpc_boundary.raw_send_acknowledgement_is_held(),
            "the raw-send acknowledgement must still be gated immediately before SIGKILL"
        );
    }
    assert!(
        worker
            .0
            .try_wait()
            .expect("recheck worker liveness immediately before SIGKILL")
            .is_none(),
        "worker must still be alive immediately before SIGKILL"
    );
    assert_eq!(
        unsafe { libc::kill(worker.0.id() as libc::pid_t, libc::SIGKILL) },
        0,
        "SIGKILL the native Anvil transaction worker: {}",
        std::io::Error::last_os_error()
    );
    let worker_output = worker
        .wait_with_output()
        .expect("collect SIGKILLed native transaction worker output");
    assert_eq!(
        worker_output.status.signal(),
        Some(libc::SIGKILL),
        "the native transaction worker must be terminated by SIGKILL"
    );
    if stage == "await-broadcast-ack" {
        rpc_boundary.release_raw_send_acknowledgement();
        let release_deadline = Instant::now() + Duration::from_secs(5);
        while rpc_boundary.raw_send_acknowledgement_is_held() && Instant::now() < release_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !rpc_boundary.raw_send_acknowledgement_is_held(),
            "the proxy must release its gated response after worker death"
        );
    }
    assert_eq!(
        store.read_transaction_journal().unwrap().unwrap(),
        journal_before_kill,
        "SIGKILL must leave the exact authenticated Prepared journal bytes intact"
    );
    let checkpoint_after_kill = store.read_journal_anchor().unwrap().unwrap();
    assert!(
        bool::from(
            checkpoint_after_kill
                .as_slice()
                .ct_eq(checkpoint_before_kill.as_slice())
        ),
        "SIGKILL must leave the native Secret Service checkpoint intact"
    );

    // A zero cap is persisted as ordinary test configuration after the crash;
    // it cannot erase the existing journal authorization or liability.
    let zero_cap_config = AppConfig {
        per_session_spending_limit_inj: "0".to_owned(),
        ..config.clone()
    };
    store
        .save(&zero_cap_config)
        .expect("set the synthetic recovery configuration to a zero spending cap");
    let recovery =
        spawn_native_anvil_recovery_probe(root.path(), worker_endpoint, miner, token, stage);
    let recovery_output = wait_bounded_test_child(recovery, Duration::from_secs(60));
    let stdout = String::from_utf8_lossy(&recovery_output.stdout);
    let stderr = String::from_utf8_lossy(&recovery_output.stderr);
    assert!(
        recovery_output.status.success(),
        "fresh-process native recovery failed: stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(
        stdout.contains("test result: ok. 1 passed")
            || stderr.contains("test result: ok. 1 passed"),
        "recovery child did not report exactly one passing test: stdout={stdout:?} stderr={stderr:?}"
    );

    let recovered_bytes = store
        .read_transaction_journal()
        .expect("read journal after fresh-process recovery")
        .expect("journal remains present after recovery");
    assert_eq!(
        recovered_bytes, journal_before_kill,
        "read-only recovery and zero-cap refusal must not rewrite the Prepared liability"
    );
    let recovered_state: super::JournalState =
        serde_json::from_slice(&recovered_bytes).expect("decode recovered journal");
    assert_eq!(recovered_state.entries.len(), 1);
    let recovered = &recovered_state.entries[0];
    assert_eq!(recovered.transaction_hash, format!("{transaction_hash:#x}"));
    assert_eq!(recovered.status, TransactionStatus::Prepared);
    assert_eq!(recovered.nonce, nonce_before);
    assert_eq!(
        parse_decimal_wei(&recovered.maximum_exposure_wei).unwrap(),
        maximum_exposure
    );
    assert_eq!(
        parse_decimal_wei(
            recovered_state
                .active_session
                .as_ref()
                .unwrap()
                .authorized_exposure_wei
                .as_deref()
                .unwrap()
        )
        .unwrap(),
        authorized_before_kill,
        "fresh-process recovery must not refund or reuse the authorization"
    );
    assert_eq!(
        rpc_boundary.raw_send_count(),
        raw_sends_before + if stage == "await-broadcast-ack" { 1 } else { 0 },
        "fresh recovery and zero-cap refusal must issue no raw transaction send"
    );
    assert_eq!(
        local_pending_nonce(&parent_rpc, direct_endpoint, wallet).await,
        nonce_before + if stage == "await-broadcast-ack" { 1 } else { 0 },
        "recovery must not consume an additional Anvil nonce"
    );
}

fn spawn_native_anvil_worker(
    root: &std::path::Path,
    endpoint: &str,
    miner: Address,
    token: Address,
    ready: &std::path::Path,
    stage: &str,
) -> JournalSigkillChild {
    JournalSigkillChild(
        Command::new(std::env::current_exe().expect("resolve native Anvil test executable"))
            .args([
                "--ignored",
                "--exact",
                NATIVE_ANVIL_CHILD_TEST,
                "--nocapture",
                "--test-threads=1",
            ])
            .env(NATIVE_ANVIL_ROOT_ENV, root)
            .env(NATIVE_ANVIL_RPC_ENV, endpoint)
            .env(NATIVE_ANVIL_MINER_ENV, format!("{miner:#x}"))
            .env(NATIVE_ANVIL_TOKEN_ENV, format!("{token:#x}"))
            .env(NATIVE_ANVIL_READY_ENV, ready)
            .env(NATIVE_ANVIL_STAGE_ENV, stage)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn native Anvil transaction worker"),
    )
}

fn spawn_native_anvil_recovery_probe(
    root: &std::path::Path,
    endpoint: &str,
    miner: Address,
    token: Address,
    stage: &str,
) -> JournalSigkillChild {
    JournalSigkillChild(
        Command::new(std::env::current_exe().expect("resolve native Anvil test executable"))
            .args([
                "--ignored",
                "--exact",
                NATIVE_ANVIL_RECOVERY_CHILD_TEST,
                "--nocapture",
                "--test-threads=1",
            ])
            .env(NATIVE_ANVIL_ROOT_ENV, root)
            .env(NATIVE_ANVIL_RPC_ENV, endpoint)
            .env(NATIVE_ANVIL_MINER_ENV, format!("{miner:#x}"))
            .env(NATIVE_ANVIL_TOKEN_ENV, format!("{token:#x}"))
            .env(NATIVE_ANVIL_STAGE_ENV, stage)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fresh native Anvil recovery process"),
    )
}

fn spawn_native_anvil_zero_tip_finalization_worker(
    root: &std::path::Path,
    endpoint: &str,
    miner: Address,
    token: Address,
    ready: &std::path::Path,
) -> JournalSigkillChild {
    JournalSigkillChild(
        Command::new(std::env::current_exe().expect("resolve native Anvil test executable"))
            .args([
                "--ignored",
                "--exact",
                NATIVE_ANVIL_ZERO_TIP_FINALIZATION_WORKER_TEST,
                "--nocapture",
                "--test-threads=1",
            ])
            .env(NATIVE_ANVIL_ROOT_ENV, root)
            .env(NATIVE_ANVIL_RPC_ENV, endpoint)
            .env(NATIVE_ANVIL_MINER_ENV, format!("{miner:#x}"))
            .env(NATIVE_ANVIL_TOKEN_ENV, format!("{token:#x}"))
            .env(NATIVE_ANVIL_READY_ENV, ready)
            .env(
                NATIVE_ANVIL_STAGE_ENV,
                NATIVE_ANVIL_ZERO_TIP_FINALIZATION_STAGE,
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn zero-tip finalization worker"),
    )
}

fn spawn_native_anvil_zero_tip_finalization_recovery(
    root: &std::path::Path,
    endpoint: &str,
    miner: Address,
    token: Address,
) -> JournalSigkillChild {
    spawn_native_anvil_finalization_child(
        NATIVE_ANVIL_ZERO_TIP_FINALIZATION_RECOVERY_TEST,
        root,
        endpoint,
        miner,
        token,
        "spawn zero-tip finalization recovery process",
    )
}

fn spawn_native_anvil_zero_tip_finalization_resume(
    root: &std::path::Path,
    endpoint: &str,
    miner: Address,
    token: Address,
) -> JournalSigkillChild {
    spawn_native_anvil_finalization_child(
        NATIVE_ANVIL_ZERO_TIP_FINALIZATION_RESUME_TEST,
        root,
        endpoint,
        miner,
        token,
        "spawn finalization resumption process",
    )
}

fn spawn_native_anvil_finalization_child(
    test: &str,
    root: &std::path::Path,
    endpoint: &str,
    miner: Address,
    token: Address,
    spawn_error: &str,
) -> JournalSigkillChild {
    JournalSigkillChild(
        Command::new(std::env::current_exe().expect("resolve native Anvil test executable"))
            .args([
                "--ignored",
                "--exact",
                test,
                "--nocapture",
                "--test-threads=1",
            ])
            .env(NATIVE_ANVIL_ROOT_ENV, root)
            .env(NATIVE_ANVIL_RPC_ENV, endpoint)
            .env(NATIVE_ANVIL_MINER_ENV, format!("{miner:#x}"))
            .env(NATIVE_ANVIL_TOKEN_ENV, format!("{token:#x}"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect(spawn_error),
    )
}

fn wait_bounded_test_child(
    mut child: JournalSigkillChild,
    timeout_after: Duration,
) -> std::process::Output {
    let deadline = Instant::now() + timeout_after;
    loop {
        if child
            .0
            .try_wait()
            .expect("inspect bounded fresh-process recovery child")
            .is_some()
        {
            return child
                .wait_with_output()
                .expect("collect bounded recovery child output");
        }
        if Instant::now() >= deadline {
            let _ = child.0.kill();
            let output = child
                .wait_with_output()
                .expect("collect timed-out recovery child output");
            panic!(
                "fresh-process recovery exceeded its {timeout_after:?} bound: stdout={:?} stderr={:?}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

async fn local_native_anvil_proof_submission(
    rpc: &reqwest::Client,
    endpoint: &str,
    miner: Address,
    wallet: Address,
) -> ProofSubmission {
    let work_bytes = local_call(
        rpc,
        endpoint,
        miner,
        &AstatineMinerRead::workCall {}.abi_encode(),
    )
    .await;
    type WorkReturn = (
        bool,
        bool,
        u64,
        u64,
        u64,
        B256,
        B256,
        U256,
        U256,
        U256,
        u32,
        U256,
    );
    let work = <WorkReturn as SolValue>::abi_decode_validate(&work_bytes)
        .expect("decode the local synthetic miner work snapshot");
    let header = b"native-provider-fresh-process-crash";
    let context = WorkContext {
        chain_id: 1439,
        contract: miner,
        window_id: work.2,
        seed: work.5,
        miner: wallet,
        header: header.to_vec(),
    };
    let hasher = WorkHasher::new(&context).expect("build the synthetic local proof hasher");
    let (nonce, work_hash) = (0..10_000_u128)
        .find_map(|nonce| {
            let hash = hasher.hash(nonce);
            meets_target(hash, work.7).then_some((nonce, hash))
        })
        .expect("the local Anvil work target must have a valid synthetic proof");
    ProofSubmission {
        contract: miner,
        node_id: 1,
        window_id: work.2,
        nonce,
        header: header.to_vec(),
        work_hash,
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "child probe; invoked by the native Anvil SIGKILL recovery harness"]
async fn linux_native_provider_anvil_recovery_probe() {
    let root = PathBuf::from(
        std::env::var_os(NATIVE_ANVIL_ROOT_ENV)
            .expect("native recovery probe requires its parent-provided root"),
    );
    let endpoint = std::env::var(NATIVE_ANVIL_RPC_ENV)
        .expect("native recovery probe requires its parent-provided local RPC");
    let parsed = reqwest::Url::parse(&endpoint).expect("recovery RPC URL must parse");
    assert!(
        parsed.scheme() == "http"
            && parsed.host_str().is_some_and(|host| {
                host == "127.0.0.1" || host == "::1" || host == "localhost"
            })
            && parsed.username().is_empty()
            && parsed.password().is_none(),
        "recovery RPC must be an unauthenticated local-loopback URL"
    );
    let miner = Address::from_str(
        &std::env::var(NATIVE_ANVIL_MINER_ENV)
            .expect("native recovery probe requires its parent-provided miner"),
    )
    .expect("synthetic miner address must parse");
    let token = Address::from_str(
        &std::env::var(NATIVE_ANVIL_TOKEN_ENV)
            .expect("native recovery probe requires its parent-provided token"),
    )
    .expect("synthetic token address must parse");
    let stage = std::env::var(NATIVE_ANVIL_STAGE_ENV)
        .expect("native recovery probe requires its parent-provided crash stage");
    assert!(matches!(
        stage.as_str(),
        "after-prepare" | "await-broadcast-ack"
    ));

    // The fresh process authenticates directly against the isolated native
    // Secret Service. It does not bridge or copy checkpoint bytes through the
    // process-local cfg(test) backend.
    let store = ConfigStore::at_root_with_native_journal_anchor_for_test(root)
        .expect("fresh recovery process must verify the private unlocked provider");
    let config = store
        .load()
        .expect("load the zero-cap recovery configuration saved after SIGKILL");
    assert_eq!(config.per_session_spending_limit_inj, "0");
    let signer = recovery_signer();
    let wallet = signer_address(&signer);
    let expected_wallet = format!("{wallet:#x}");
    assert_eq!(
        config.wallet_address.as_deref(),
        Some(expected_wallet.as_str())
    );
    let rpc = local_rpc_client();
    let network = NetworkClient::local_test_client(
        &endpoint,
        miner,
        local_code_hash(&rpc, &endpoint, miner).await,
        token,
        local_code_hash(&rpc, &endpoint, token).await,
        9,
    )
    .expect("construct read-only local Anvil recovery client");

    let mut recovery = TransactionManager::open_for_read_only_recovery(
        &store,
        &config,
        wallet,
        token,
        Arc::new(HistoryTelemetry::default()),
    )
    .expect("fresh process must authenticate the existing native-backed journal");
    let before = recovery.journal.state.clone();
    assert_eq!(before.entries.len(), 1);
    let active_session = before
        .active_session
        .as_ref()
        .expect("recovered journal retains its original authorized session");
    assert_eq!(
        parse_decimal_wei(&active_session.limit_wei).unwrap(),
        parse_inj_wei("1").unwrap(),
        "zero recovery cap must not rewrite the session's original consent ceiling"
    );
    assert!(!active_session.closed);
    let prepared = before.entries[0].clone();
    assert_eq!(prepared.status, TransactionStatus::Prepared);
    let hash = entry_hash(&prepared).expect("recovered Prepared entry has a transaction hash");
    let authorized_before = recovery.journal.session_authorized_total().unwrap();
    let exposure_before = recovery.journal.pending_exposure().unwrap();
    assert!(exposure_before > U256::ZERO);
    assert_eq!(
        exposure_before,
        parse_decimal_wei(&prepared.maximum_exposure_wei).unwrap()
    );
    assert_eq!(authorized_before, exposure_before);
    assert!(authorized_before <= parse_inj_wei("1").unwrap());

    let known = network
        .transaction_known(hash)
        .await
        .expect("query local Anvil transaction visibility after process restart");
    assert_eq!(
        known,
        stage == "await-broadcast-ack",
        "the pre-ack stage must be visible at Anvil; the after-prepare stage must not"
    );
    assert!(
        network
            .transaction_receipt(hash)
            .await
            .expect("query the synthetic local transaction receipt")
            .is_none(),
        "automine is disabled and neither crash case may have a receipt"
    );
    assert_eq!(
        network.pending_nonce(wallet).await.unwrap(),
        prepared.nonce + if known { 1 } else { 0 },
        "fresh recovery observes the existing nonce state and never consumes another nonce"
    );
    recovery
        .reconcile(&network)
        .await
        .expect("read-only recovery must observe without rebroadcasting");
    assert_eq!(
        recovery.journal.entry(hash).unwrap().status,
        TransactionStatus::Prepared,
        "neither missing nor unacknowledged RPC evidence promotes Prepared to Broadcast"
    );
    assert_eq!(
        recovery.journal.pending_exposure().unwrap(),
        exposure_before
    );
    assert_eq!(
        recovery.journal.session_authorized_total().unwrap(),
        authorized_before
    );
    drop(recovery);

    let journal_after_recovery = store.read_transaction_journal().unwrap().unwrap();
    let checkpoint_after_recovery = store.read_journal_anchor().unwrap().unwrap();
    let mut zero_cap_manager = TransactionManager::open(&store, &config, wallet, token)
        .expect("zero-cap normal manager may observe but cannot create new liability");
    assert_eq!(zero_cap_manager.budget_remaining().unwrap(), U256::ZERO);
    let submission = local_native_anvil_proof_submission(&rpc, &endpoint, miner, wallet).await;
    let refusal = zero_cap_manager
        .submit_proof(&network, &signer, submission)
        .await
        .expect_err("zero-cap recovery must refuse a new signature before authorization");
    assert_eq!(
        transaction_policy_refusal(&refusal),
        Some(TransactionPolicyRefusalKind::SigningDisabled),
        "the explicit zero-cap policy, not a stale-session or RPC failure, must refuse signing"
    );
    assert_eq!(zero_cap_manager.journal.state.entries.len(), 1);
    assert_eq!(
        zero_cap_manager.journal.entry(hash).unwrap().status,
        TransactionStatus::Prepared
    );
    assert_eq!(
        zero_cap_manager.journal.pending_exposure().unwrap(),
        exposure_before
    );
    assert_eq!(
        zero_cap_manager.journal.session_authorized_total().unwrap(),
        authorized_before,
        "zero-cap refusal must not reuse or increase the durable authorization"
    );
    drop(zero_cap_manager);
    assert_eq!(
        store.read_transaction_journal().unwrap().unwrap(),
        journal_after_recovery,
        "a zero-cap refused attempt must not rewrite authenticated journal state"
    );
    let checkpoint_after_zero_cap = store.read_journal_anchor().unwrap().unwrap();
    assert!(
        bool::from(
            checkpoint_after_zero_cap
                .as_slice()
                .ct_eq(checkpoint_after_recovery.as_slice())
        ),
        "a zero-cap refused attempt must not advance the native checkpoint"
    );
}

fn native_zero_tip_finalization_child_environment() -> (PathBuf, String, Address, Address) {
    let root = PathBuf::from(
        std::env::var_os(NATIVE_ANVIL_ROOT_ENV)
            .expect("zero-tip finalization child requires its parent-provided root"),
    );
    let endpoint = std::env::var(NATIVE_ANVIL_RPC_ENV)
        .expect("zero-tip finalization child requires its parent-provided local RPC");
    let parsed = reqwest::Url::parse(&endpoint).expect("finalization RPC URL must parse");
    assert!(
        parsed.scheme() == "http"
            && parsed.host_str().is_some_and(|host| {
                host == "127.0.0.1" || host == "::1" || host == "localhost"
            })
            && parsed.username().is_empty()
            && parsed.password().is_none(),
        "finalization RPC must be an unauthenticated local-loopback URL"
    );
    let miner = Address::from_str(
        &std::env::var(NATIVE_ANVIL_MINER_ENV)
            .expect("zero-tip finalization child requires its parent-provided miner"),
    )
    .expect("synthetic finalization miner address must parse");
    let token = Address::from_str(
        &std::env::var(NATIVE_ANVIL_TOKEN_ENV)
            .expect("zero-tip finalization child requires its parent-provided token"),
    )
    .expect("synthetic finalization token address must parse");
    (root, endpoint, miner, token)
}

async fn native_zero_tip_finalization_network(
    endpoint: &str,
    miner: Address,
    token: Address,
) -> NetworkClient {
    let rpc = local_rpc_client();
    NetworkClient::local_test_client_with_rpc_timeout(
        endpoint,
        miner,
        local_code_hash(&rpc, endpoint, miner).await,
        token,
        local_code_hash(&rpc, endpoint, token).await,
        9,
        NATIVE_ANVIL_WORKER_RPC_TIMEOUT,
    )
    .expect("construct local finalization network client")
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "child probe; invoked by the zero-tip finalization SIGKILL harness"]
async fn linux_native_provider_anvil_zero_tip_finalization_worker() {
    let (root, endpoint, miner, token) = native_zero_tip_finalization_child_environment();
    let ready = PathBuf::from(
        std::env::var_os(NATIVE_ANVIL_READY_ENV)
            .expect("zero-tip finalization worker requires its parent-provided ready path"),
    );
    let stage = std::env::var(NATIVE_ANVIL_STAGE_ENV)
        .expect("zero-tip finalization worker requires its parent-provided stage");
    assert_eq!(stage, NATIVE_ANVIL_ZERO_TIP_FINALIZATION_STAGE);

    let store = ConfigStore::at_root_with_native_journal_anchor_for_test(root)
        .expect("worker must inherit the isolated native checkpoint provider");
    let config = store
        .load()
        .expect("load the parent-created finalization configuration");
    let signer = recovery_signer();
    let wallet = signer_address(&signer);
    assert_eq!(
        config.wallet_address.as_deref(),
        Some(format!("{wallet:#x}").as_str())
    );
    let network = native_zero_tip_finalization_network(&endpoint, miner, token).await;
    let finalizable = wait_for_native_finalizable_window(&network, wallet).await;
    let window_id = finalizable.work.window_id;
    let mut manager = TransactionManager::open(&store, &config, wallet, token)
        .expect("open the authenticated finalization journal");

    let prepare_ready = ready.clone();
    manager.set_post_prepare_boundary_hook(Box::new(move || {
        let staged = prepare_ready.with_extension("staged");
        std::fs::write(&staged, format!("window={window_id}"))
            .expect("signal the parent after durable finalization preparation");
        std::fs::rename(&staged, &prepare_ready)
            .expect("atomically signal the prepared finalization boundary");
        loop {
            std::thread::park_timeout(Duration::from_secs(1));
        }
    }));
    let result = manager
        .finalize_window_unconfirmed(&network, &signer, miner, 1, window_id)
        .await;
    panic!(
        "zero-tip finalization worker unexpectedly passed its preparation boundary: {result:?}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "child probe; invoked by the zero-tip finalization SIGKILL harness"]
async fn linux_native_provider_anvil_zero_tip_finalization_recovery() {
    let (root, endpoint, miner, token) = native_zero_tip_finalization_child_environment();
    let store = ConfigStore::at_root_with_native_journal_anchor_for_test(root)
        .expect("fresh recovery process must authenticate the existing native journal");
    let config = store
        .load()
        .expect("load the parent-created finalization configuration");
    let signer = recovery_signer();
    let wallet = signer_address(&signer);
    assert_eq!(
        config.wallet_address.as_deref(),
        Some(format!("{wallet:#x}").as_str())
    );
    let rpc = local_rpc_client();
    let network = native_zero_tip_finalization_network(&endpoint, miner, token).await;
    let mut manager = TransactionManager::open(&store, &config, wallet, token)
        .expect("fresh process must recover the existing finalization journal");

    let before = manager.journal.state.clone();
    assert_eq!(
        before.entries.len(),
        1,
        "the fresh process must recover exactly one signed finalization"
    );
    let entry = before.entries[0].clone();
    assert_eq!(entry.action, TransactionAction::FinalizeWindow);
    assert_eq!(entry.status, TransactionStatus::Prepared);
    let hash = entry_hash(&entry).expect("recovered finalization has a transaction hash");
    let reconstructed = super::reconstruct_identical_raw(&entry, &signer)
        .expect("a zero-tip finalization must reconstruct from the journal after restart");
    assert_eq!(
        keccak256(&reconstructed),
        hash,
        "restart reconstruction must reproduce the journaled zero-tip hash"
    );
    let authorization_before = manager.journal.session_authorized_total().unwrap();
    let exposure_before = manager.journal.pending_exposure().unwrap();
    assert!(exposure_before > U256::ZERO);
    assert_eq!(authorization_before, exposure_before);
    assert_eq!(
        local_pending_nonce(&rpc, &endpoint, wallet).await,
        entry.nonce,
        "the pre-send crash must leave the wallet nonce untouched"
    );
    assert!(
        network.transaction_receipt(hash).await.unwrap().is_none(),
        "the pre-send crash point must have no receipt"
    );
    let journal_before_denied = store.read_transaction_journal().unwrap().unwrap();

    // A guard that cannot prove the current finalization window must defer,
    // never broadcast, and never rewrite the authenticated liability.
    manager
        .replay_identical_head_of_line(&network, &signer, &HashMap::new())
        .await
        .unwrap();
    assert_eq!(
        store.read_transaction_journal().unwrap().unwrap(),
        journal_before_denied,
        "a denied finalization guard must not rewrite the journal"
    );
    assert_eq!(
        manager.journal.entry(hash).unwrap().status,
        TransactionStatus::Prepared
    );
    let denied = manager
        .head_of_line_blockage()
        .expect("denied replay must report its guard observation");
    assert!(!denied.replay_permitted);
    assert!(!denied.exhausted);
    assert_eq!(
        manager.journal.pending_exposure().unwrap(),
        exposure_before
    );
    sleep(Duration::from_millis(1_200)).await;

    // Build the replay state exactly as the mining loop does from a fresh
    // verified snapshot.
    let snapshot = network
        .snapshot(Some(wallet))
        .await
        .expect("read the fresh finalization snapshot");
    let node = snapshot
        .nodes
        .iter()
        .find(|node| node.id == 1)
        .and_then(|node| node.state.as_ref())
        .expect("fresh finalization state is available");
    assert_eq!(node.work.window_id, entry.window_id);
    assert!(
        node.finalizable && !node.mining_paused,
        "the fresh node state must still report the journaled window as finalizable"
    );
    let replay_state = HashMap::from([(
        (miner, 1_u8),
        super::FinalizationReplayState::Current {
            window_id: node.work.window_id,
            finalizable: node.finalizable && !node.mining_paused,
        },
    )]);
    manager
        .replay_identical_head_of_line(&network, &signer, &replay_state)
        .await
        .expect("the real guard path must replay the zero-tip finalization");

    assert_eq!(
        manager.journal.entry(hash).unwrap().status,
        TransactionStatus::Broadcast,
        "the accepted identical replay must mark the journaled finalization broadcast"
    );
    assert_eq!(
        manager.journal.state.entries.len(),
        1,
        "replay must not create a second authorization"
    );
    assert_eq!(
        manager.journal.session_authorized_total().unwrap(),
        authorization_before,
        "replay must not duplicate or refund the session authorization"
    );
    assert_eq!(
        manager.journal.pending_exposure().unwrap(),
        exposure_before,
        "replay must keep the reserved maximum exposure"
    );
    assert!(
        manager
            .permanent_liability_reason_for(1, entry.window_id)
            .is_none(),
        "a successful identical replay must not classify the liability as permanent"
    );
    let replay = manager
        .head_of_line_blockage()
        .expect("successful replay reports its head-of-line outcome");
    assert_eq!(replay.hash, hash);
    assert_eq!(replay.attempts, 1);
    assert!(replay.replay_permitted);
    assert!(replay.head_present);
    assert!(!replay.exhausted);
    assert!(network.transaction_known(hash).await.unwrap());
    assert!(network.transaction_receipt(hash).await.unwrap().is_none());
    assert_eq!(
        network.pending_nonce(wallet).await.unwrap(),
        entry.nonce + 1,
        "the replayed finalization must occupy exactly one pending nonce"
    );

    rpc_request_local(&rpc, &endpoint, "evm_mine", serde_json::json!([]))
        .await
        .expect("mine the replayed finalization");
    manager.reconcile(&network).await.unwrap();
    manager.reconcile(&network).await.unwrap();
    let settled = manager.journal.entry(hash).unwrap();
    assert_eq!(settled.status, TransactionStatus::MinedSuccess);
    assert_eq!(settled.receipt_status, Some(true));
    assert!(settled.receipt_block.is_some());
    assert_eq!(
        manager.journal.session_authorized_total().unwrap(),
        authorization_before,
        "settlement must not refund the session authorization"
    );
    assert_eq!(
        manager.journal.pending_exposure().unwrap(),
        U256::ZERO,
        "settlement must resolve the reserved exposure without duplicating it"
    );
    assert_eq!(manager.journal.state.entries.len(), 1);
    let receipt = network
        .transaction_receipt(hash)
        .await
        .unwrap()
        .expect("the settled finalization has a canonical receipt");
    assert!(receipt.status);
    assert_eq!(receipt.transaction_hash, hash);
    assert_eq!(
        local_pending_nonce(&rpc, &endpoint, wallet).await,
        entry.nonce + 1,
        "the finalization must remain a single transaction after settlement"
    );
    let after = network
        .snapshot(Some(wallet))
        .await
        .expect("read the post-finalization snapshot");
    let advanced = after
        .nodes
        .iter()
        .find(|node| node.id == 1)
        .and_then(|node| node.state.as_ref())
        .expect("post-finalization node state is available");
    assert!(
        advanced.work.window_id > entry.window_id,
        "finalization must advance the node past the journaled window"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "child probe; invoked by the zero-tip finalization SIGKILL harness"]
async fn linux_native_provider_anvil_zero_tip_finalization_resume() {
    let (root, endpoint, miner, token) = native_zero_tip_finalization_child_environment();
    let store = ConfigStore::at_root_with_native_journal_anchor_for_test(root)
        .expect("resumption process must authenticate the existing native journal");
    let config = store
        .load()
        .expect("load the parent-created finalization configuration");
    let signer = recovery_signer();
    let wallet = signer_address(&signer);
    let rpc = local_rpc_client();
    let network = native_zero_tip_finalization_network(&endpoint, miner, token).await;
    let mut manager = TransactionManager::open(&store, &config, wallet, token)
        .expect("resumption process must open the settled finalization journal");

    let before = manager.journal.state.clone();
    assert_eq!(
        before.entries.len(),
        1,
        "resumption starts from exactly one settled finalization"
    );
    let settled = before.entries[0].clone();
    assert_eq!(settled.action, TransactionAction::FinalizeWindow);
    assert_eq!(settled.status, TransactionStatus::MinedSuccess);
    let settled_hash = entry_hash(&settled).expect("settled finalization has a transaction hash");
    let settled_window = settled.window_id;
    let settled_nonce = settled.nonce;
    let settled_exposure = parse_decimal_wei(&settled.maximum_exposure_wei).unwrap();
    let authorization_before = manager.journal.session_authorized_total().unwrap();
    assert_eq!(authorization_before, settled_exposure);

    rpc_request_local(&rpc, &endpoint, "evm_increaseTime", serde_json::json!([120]))
        .await
        .expect("expire the next synthetic finalization window");
    rpc_request_local(&rpc, &endpoint, "evm_mine", serde_json::json!([]))
        .await
        .expect("mine the next expired synthetic finalization window");
    let finalizable = wait_for_native_finalizable_window(&network, wallet).await;
    assert!(
        finalizable.work.window_id > settled_window,
        "resumption must target a later finalization window"
    );
    let next_window = finalizable.work.window_id;
    let resumed_hash = manager
        .finalize_window_unconfirmed(&network, &signer, miner, 1, next_window)
        .await
        .expect("the settled manager must authorize and broadcast the next finalization");

    let after = manager.journal.state.clone();
    assert_eq!(
        after.entries.len(),
        2,
        "resumption must create exactly one new finalization authorization"
    );
    let resumed = after
        .entries
        .iter()
        .find(|entry| entry.transaction_hash == format!("{resumed_hash:#x}"))
        .expect("resumed finalization is journaled");
    assert_eq!(resumed.action, TransactionAction::FinalizeWindow);
    assert_eq!(resumed.window_id, next_window);
    assert_eq!(resumed.nonce, settled_nonce + 1);
    assert_eq!(resumed.status, TransactionStatus::Broadcast);
    assert!(
        after
            .entries
            .iter()
            .filter(|entry| entry.transaction_hash == format!("{settled_hash:#x}"))
            .count()
            == 1,
        "resumption must not duplicate the settled finalization"
    );
    let resumed_exposure = parse_decimal_wei(&resumed.maximum_exposure_wei).unwrap();
    assert_eq!(
        manager.journal.session_authorized_total().unwrap(),
        settled_exposure + resumed_exposure,
        "resumption must authorize only the new finalization"
    );
    assert!(network.transaction_known(resumed_hash).await.unwrap());
    assert!(
        network
            .transaction_receipt(resumed_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        local_pending_nonce(&rpc, &endpoint, wallet).await,
        settled_nonce + 2,
        "resumption must consume exactly one new nonce"
    );
}
