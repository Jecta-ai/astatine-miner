# Astatine Miner

Astatine is an open-source Proof-of-Work mining project on Injective EVM. Miners search for valid hashes locally on CPUs or compatible GPUs; Injective contracts verify submissions and settle each work window on-chain. GPU acceleration does not change the canonical SHA-256d work algorithm.

The mining table labels an Astatine mining-window ID as `BLOCK`; this is not the separate Injective EVM block height.

## Nine-node mining

The protocol has nine independent mining nodes, each with its own work and window state. A miner can work across all nine nodes or select specific nodes with `--nodes`. Each selected node is observed and scheduled independently. Inactive nodes report `WAIT GENESIS`; the CLI never calls `activateGenesis()`. See [Nine-node activation and genesis](#nine-node-activation-and-genesis) for activation checks and scheduling behavior.

## Scope and safety

This repository contains the operational Rust command-line miner source. It provides no self-updater, automatic installer, or automatic rollback. The published `v0.1.0-testnet.9` prerelease provides archives for macOS ARM64, Linux x86_64, and Windows x86_64. A live read-only `gh api 'repos/Jecta-ai/astatine-miner/releases?per_page=100'` query on 2026-12-06 observed it as a non-draft prerelease published 2026-12-01T12:54:19Z with three platform archives, `SHA256SUMS`, and `release-provenance.json`. A separate direct live read-only `gh api repos/Jecta-ai/astatine-miner/releases/tags/v0.1.0-testnet.9` check on 2026-12-06 returned exit 0 with `draft=false`, `prerelease=true`, and `immutable=true`. The public release exists, but publication authorization is unresolved and inconsistent with its current release body, which still states that publication is not authorized and that final release controls remain outstanding. This README does not claim that publication authorization, final release controls, or attestations were validated, and it does not endorse automatic installation or an authenticated update path. This branch is unreleased. The local `v0.1.0-testnet.9` tag resolves to source commit `58001299fa6f5d4f96ee215347ea23ecfe79ee37`, which predates the branch interfaces; no claim is made about the contents of any published or downloaded binary. Verify release identity and artifact trust through the authenticated release record, exact tag and commit, CI, attestations, and immutable-release controls. See the [macOS ARM64 installation and safety guide](MACOS_ARM64.md), [Linux x86_64 installation and safety guide](LINUX_X86_64.md), and [Windows x86_64 installation and safety guide](WINDOWS_X86_64.md).

Astatine trusts the selected RPC provider for blockchain state, receipts, and reward evidence; it does not cryptographically authenticate all RPC data. Automatic AST reward forwarding is disabled. Paid proof submission and finalization consume INJ fees and gas and do not guarantee a reward. The bundled deployment targets Injective Testnet; mainnet transaction signing is disabled. Keep wallets, credentials, configuration, and transaction journals separate from executables, and never overwrite or delete state during an upgrade. Windows native distribution is prepared for `v0.1.0-testnet.9` with hardened private-state permissions and isolated safe-path handling; GPU operation on Windows remains unqualified. Historical build or GPU results do not establish qualification; Windows acceptance requires the native Windows build, safe-path verification, and the authenticated release record.

## Build

Build from source with the pinned Rust toolchain:

```sh
cargo build --locked --release
./target/release/astatine --version
```

`rust-toolchain.toml` pins Rust `1.94.1`; the crate's `rust-version` is a minimum, not an independent exact-version guarantee. CI checks the compiler identity. A Linux x86_64 release dry-run is described in `support/release/README.md`; it is not a public release or an approval to publish. `support/paste-shim` is a local patch of the `paste` crate and must remain in place.

### Repository identity

`support/release-repository.txt` is a compiled build input containing only an owner/name pair; `build.rs` emits `ASTATINE_RELEASE_REPOSITORY=OWNER/REPOSITORY` and does not read or emit a numeric repository ID. The miner does not read this variable at runtime. Numeric repository IDs and release commit identities must be verified from the hosting service and the authenticated release record; do not infer them from this source tree, an older binary, a checksum file, or an installation guide. Changing this file, or any other compiled input, requires a rebuild and requalification rather than a documentation-only edit.

Stop the miner before replacing an executable. Keep the previous executable and preserve configuration, wallets, credentials and transaction journals separately. On Linux the default state is under `${XDG_CONFIG_HOME:-$HOME/.config}/astatine`, on macOS under `~/Library/Application Support/Astatine`, and on Windows under `%APPDATA%\Astatine`. Custom state locations may differ. Never overwrite or delete state during an upgrade; downgrade compatibility is not guaranteed.

## Mining operation

### Paid-session authorization limit

Paid mining checks the durable remaining session authorization against the canonical 0.003 INJ proof fee. When less than one proof fee remains, the run latches `SESSION LIMIT REACHED`: CPU/GPU workers stop, queued proofs are discarded, and no new proof or finalization transaction is signed. The comparison is strict, so exactly 0.003 INJ remaining is not treated as exhausted. The authorization counter is not reduced by a later receipt or observer snapshot.

The dashboard remains open until a shutdown signal, displays the terminal state, and continues read-only chain observation and recovery of transactions that were already in flight. If the observer stalls or fails, the miner reports monitoring degradation and marks its last verified block stale; it does not exit or start a new session automatically. Starting below the proof-fee threshold skips worker initialization and signer unlocking. In per-run policy mode, a later explicit `astatine mine` invocation starts its own fresh session under the existing approved policy; the current run is never automatically refilled.

### Graceful shutdown signals

On Unix, `SIGINT` (Ctrl+C) and `SIGTERM` take the same graceful shutdown path, including on macOS; Linux additionally handles `SIGHUP`. macOS does not install a `SIGHUP` handler, so terminal-hangup semantics remain unchanged there. Windows keeps the Tokio Ctrl+C handler.

On Unix, the delivery flag is set directly from the operating-system signal handler. The first delivered signal reason is latched; later signals do not replace the reason reported to the operator. The transaction manager acquires an exclusive signing permit immediately before producing a signature; successful permit acquisition followed by a delivery re-check is the pre-sign linearization point. A stop visible at that barrier prevents signing, but any authorization already persisted remains charged even when no transaction is signed or broadcast. The pre-authorization check rejects an already-visible shutdown; a shutdown racing with authorization persistence can still leave that authorization charged. A permit acquired before delivery classifies that signing section as already in flight. Mining workers stop and queued proofs are discarded without submission. A transaction whose authorization and local signature already completed before the stop is never silently dropped: its durable `Prepared` journal entry, charged maximum exposure, and unresolved liability are preserved. The exact signed bytes may be replayed identically after restart when the journaled request can be reproduced byte-for-byte, but no different intent or nonce is signed. If unresolved exposure keeps the legacy session open, the process reports that recovery is required rather than deleting or rewriting the journal. A restart requires the documented recovery or explicit session confirmation.

A signal delivered during the final synchronous signing step cannot un-sign local memory, but the journal authorization is durable before signing and the raw transaction is not broadcast without the prepared entry. Additional signals are ignored while graceful shutdown completes. If shutdown persistence fails, the error is reported; a subsequent legacy-session resume requires explicit confirmation.

A shutdown delivered after the durable `Prepared` entry is written allows bounded identical broadcast attempts. An acknowledged response records `Broadcast`, and a client-reported ambiguous or in-flight failure records `Unknown`. A provable pre-send failure or an outer timeout can leave `Prepared`; the outer timeout cannot establish whether a request escaped. Shutdown may discard an in-memory result after its grace period, so the durable journal remains authoritative. A process crash after `Prepared` is persisted but before a broadcast outcome is durable leaves a `Prepared` liability that remains unresolved without sufficient RPC evidence. It is not blindly cleared or refunded. During a live run, the journal monitor may replay the exact same signed bytes when that transaction owns the next canonical nonce and has no receipt; after restart, the journaled request is re-signed and its hash must match before anything is broadcast. Read-only recovery may settle the liability or classify it `Unknown` when evidence supports that. This remains a fail-closed conditional blocker, not an automatically cleared state.

Hidden wallet-password, recovery-phrase, and BIP-39 passphrase prompts on Unix use a scoped `/dev/tty` reader instead of `rpassword`'s blocking read. The reader disables echo and `ISIG`, uses nonblocking reads with bounded waits, and owns termios restoration in a single RAII guard on the calling thread. It does not use a detached reader thread or install its own signal handler. `init`, standalone `wallet create`/`wallet import`, and mining unlock install the shared shutdown signal before prompting. A typed Ctrl-C is consumed as an input byte and returns `Interrupted` without raising SIGINT, so it cannot terminate the process before restoration. An external SIGINT or SIGTERM, and SIGHUP on Linux, latches the shared shutdown flag; the prompt observes it within the bounded read interval, restores the terminal, and cancels. Cancellation and read errors discard pending terminal input before restoring canonical mode, so queued secret bytes cannot reach the restored shell; a successful prompt restores without discarding the next queued input. The hidden-input buffer is preallocated and zeroized on removal, clear, error, and drop. The cancelled prompt does not store a new wallet or start a spending session or transaction. An `init` cancellation can leave an earlier staged encrypted keystore in place without selecting it; it is not deleted automatically. macOS deliberately does not install a SIGHUP handler, so its terminal-hangup semantics remain unchanged. If shutdown is already latched before unlock, the prompt is skipped before keystore access.

Windows keeps its pre-existing blocking prompt behavior; the Unix-only prompt shutdown handler is not installed for `init` or standalone wallet commands there, so default console cancellation semantics are not suppressed. Mining and recovery retain their existing Tokio Ctrl+C handling.

Residual limits remain. A signal delivered before the command installs its handler retains the OS default disposition. `SIGKILL`, a panic configured to abort, power loss, or a terminal that has already hung up can still prevent restoration; no userspace code runs after `SIGKILL`, and the terminal driver may retain queued input until the terminal session ends. If `TCSAFLUSH`/`tcflush` itself fails, the command surfaces the failure; the hidden-prompt restoration guard also retries `TCSAFLUSH` on drop. No guarantee is made beyond what the kernel accepts. A shutdown delivered outside a terminal prompt during `init` or wallet setup latches but may not abort a network or filesystem operation immediately; the command stops at the next prompt boundary or completes the current atomic save. `/dev/tty` being unavailable fails the hidden prompt closed rather than falling back to redirected input. The Linux SIGHUP restoration path is exercised by disposable controlling-terminal tests; macOS has no SIGHUP handler by design.

On Unix, signal handlers are installed at the start of mining, recovery, init, and standalone wallet create/import commands. The operating system installs one signal handler at a time, so a signal delivered before its specific handler is installed retains the OS default disposition. That residual process-start window precedes configuration, journal, signing, and hidden-prompt activity; it cannot be made atomic with the available OS APIs.

An open legacy spending session is never silently resumed across a process boundary. On restart, `astatine mine` asks for explicit confirmation before reusing the session and its remaining authorization, including when the previous process crashed or could not persist the final session close. The prompt defaults to no; declining leaves the session, authorization counter, and any liabilities unchanged. Use `astatine init` or `astatine mine --new-session` to explicitly authorize a new session. Per-run sessions are unaffected, and unresolved legacy exposure still follows the `astatine recover` path.

### Competitive proof resubmission

Mining continues after a proof is submitted. The CLI can submit another proof for the same node and window only after a fresh verified chain snapshot confirms that it is strictly better than the current incumbent. Each additional on-chain submission costs the current `0.003 INJ` fee plus gas; if another miner takes the lead after preflight but before inclusion, the contract can reject the proof while the fee is still spent. A temporary lead does not guarantee a reward: only the winning wallet at window finalization receives that window's reward.

### GPU mining

CPU remains the default and requires no GPU driver:

```sh
astatine mine --device cpu
```

Use a validated physical GPU explicitly, or request GPU preference with automatic CPU fallback:

```sh
astatine mine --device gpu
astatine mine --device auto
astatine mine --device gpu --nodes 1,3,5
astatine mine --device gpu --compute-only
```

Explicit `gpu` mode validates the selected physical GPU backend by executing its canonical SHA-256d self-test before mining. On supported Linux and Windows systems, native CUDA is preferred; the existing physical Vulkan, DirectX 12, and Metal backends remain available where supported. If no physical GPU backend passes its self-test, explicit GPU mode stops with an actionable error and never substitutes CPU mining. `auto` performs a short canonical-work comparison and chooses GPU only when its measured throughput is more than 10% faster than CPU; otherwise it chooses CPU. Auto mode also falls back to CPU if GPU operation later fails. Any in-flight GPU nonce range is abandoned on failure, not reassigned. `--threads` controls CPU mining workers; GPU mode uses a dedicated controller and does not start the full CPU mining pool.

Every GPU candidate is rehashed with the canonical Rust `WorkHasher` before it enters the existing bounded proof inbox. The existing proof preflight, journal, signing, submission, finalization, and reward-reconciliation paths remain authoritative. The GPU module does not own wallets, RPC connections, or transaction signing.

### Native NVIDIA CUDA mining

On Linux x86_64/aarch64 and Windows x86_64, `--device gpu` prefers the native CUDA Driver API backend when an NVIDIA device passes its runtime SHA-256d self-test. A compatible CUDA 12.0-or-newer driver and compute capability 5.2 or newer are required. The miner dynamically loads the driver (`libcuda.so.1` on Linux or `nvcuda.dll` on Windows); a CUDA Toolkit, `nvcc`, NVRTC, Vulkan graphics libraries, and a display server are not required on the mining host.

The CUDA kernel is precompiled PTX embedded in the executable. Its `.cu` source and pinned-container reproduction instructions are in `src/gpu/cuda/` and `support/cuda/`. Every CUDA candidate is rehashed by the canonical CPU implementation. CUDA is only selected after actual kernel execution and self-test; if it is unavailable, existing physical Vulkan/DirectX backends may be tried. Explicit GPU mode never substitutes CPU hashing.

### Nine-node activation and genesis

Mining can be started before selected contracts activate. Verified, inactive nodes show `WAIT GENESIS`; when all selected nodes are inactive the dashboard shows `WAITING FOR GENESIS`. The observer checks selected inactive nodes approximately once per second with read-only `work()` calls and a bounded three-node concurrency limit. Active nodes keep the normal observer cadence.

An activation candidate triggers the existing canonical full-snapshot path. The miner rechecks the chain ID, pinned runtime code, ABI coherence and canonical Rust/Solidity `computeWorkHash` parity before publishing eligible work to the existing node scheduler. Partial activation is handled independently per node; nine-node atomic Coordinator activation is discovered by the same mechanism. The CLI never calls `activateGenesis()` or the Coordinator, never asks the user to restart, and does not create mining nonce ranges or paid transactions for unstarted nodes. There is no new init configuration.

```sh
astatine mine --device gpu --nodes 1,2,3,4,5,6,7,8,9
```

The existing proof verification, spending cap, minimum reserve, transaction journal, recovery, and reorganization handling remain in force after activation. Automatic AST reward forwarding remains disabled because the selected RPC can fabricate reward evidence.

### Pinned local Anvil fixtures

Lifecycle and nine-node Anvil tests use checked-in bytecode fixtures and do not build adjacent contract worktrees. The miner fixture is pinned to Solidity source commit `80e8f7cbeb21b18bc5f7475d8b751c9d9e8fb9d1`; the Genesis Coordinator fixture is pinned to `c710b4d7add5f10de326487d0ff851eb926499c6`. The local `MockAST` remains a test-only fixture from its separately recorded source. The miner fixture's `work().submissionFee` is validated against the protocol constant `3000000000000000` wei (`0.003 INJ`). Fixture provenance, hashes, consumers, and regeneration limits are recorded in [tests/fixtures/PROVENANCE.json](tests/fixtures/PROVENANCE.json) and summarized in [tests/fixtures/README.md](tests/fixtures/README.md); `support/verify-fixture-provenance.py` rechecks the inventory offline.

Inspect local compute adapters and run their real shader self-test without connecting to RPC or unlocking a wallet:

```sh
astatine devices
```

The wgpu backends target Metal on macOS, Direct3D 12 or Vulkan on Windows, and Vulkan on Linux. Driver and hardware support varies. Native CUDA Driver API support is included for compatible NVIDIA devices.

Physical mining tests have been performed on Linux and macOS, including NVIDIA CUDA mining on Linux and Apple Metal mining on macOS. Physical mining and GPU runtime testing have not yet been performed on Windows. Windows builds and automated CI tests have passed, but Windows GPU functionality remains physically unverified.

Those are historical reports, not platform qualification of a current release. macOS GPU behavior has been reported as satisfactory; raw GPU and paid-transaction acceptance logs are not attached here. The documented archive targets are macOS ARM64, Linux x86_64, and Windows x86_64; each requires its native release acceptance. `support/cuda/GPU_EVIDENCE.md` records the surviving CUDA artifact attribution, its build-provenance gaps, and the exact capture procedure required before a physical result can be tied to a release commit.

| Platform / GPU | Preferred backend | Recorded validation |
|---|---|---|
| Linux x86_64 · NVIDIA RTX 3070 | CUDA Driver API | Physical CUDA mining and runtime testing performed |
| macOS · Apple Silicon M4 | Metal | Physical Metal mining and shader/Anvil lifecycle testing performed |
| Windows x86_64 · NVIDIA GPU | CUDA Driver API | Native builds and automated CI passed; no physical mining or GPU runtime testing |
| Other supported adapters | Vulkan / Direct3D 12 / Metal | Runtime selection still requires the backend self-test; physical validation depends on the specific device and driver |

Adapter enumeration or a successful native build is not itself a GPU correctness test.

Run a local, read-only CPU/GPU benchmark on identical canonical work (no wallet or RPC required):

```sh
astatine benchmark
astatine benchmark --seconds 10 --threads 4
```

The report includes three repeated CPU/GPU samples by default, compares results with the supplied Testnet.11 M4/Metal reference and historical Testnet.10 reference, separates initialization/self-test time from timed throughput, and records host-stage timings and JSON output when requested. GPU compute timestamps are reported only where supported; otherwise dispatch-to-readback is identified as wall latency. `--profile` sweeps all supported batch and workgroup sizes; `--compare-full-sha` compares full SHA-256 with the cached-midstate path, and `--serial` disables the bounded two-batch overlap for comparison. Example:

```sh
astatine benchmark --seconds 10 --threads 4 --batch-size 262144 --workgroup-size 32 --compare-full-sha --output-json gpu-ab.json
```

Use measured results for the installed hardware. The GPU shader implements SHA-256d only; it does not alter the PoW protocol.

Measured throughput depends on the installed hardware and driver, so run `astatine benchmark` on the target machine. Metal exposes no wgpu GPU timestamp queries on the tested adapter, so dispatch-to-readback is wall latency, not isolated shader time.

## Usage

```sh
astatine init
astatine init --per-run-sessions
astatine mine
astatine recover
astatine mine --device cpu
astatine mine --new-session
astatine mine --device gpu --nodes 1,2,3,4,5,6,7,8,9
astatine mine --device auto --nodes 1,3,5
astatine mine --device gpu --compute-only
astatine devices
astatine benchmark
astatine wallet address
astatine status
astatine status --json
astatine capabilities --json
```

### Capability discovery

`astatine capabilities --json` prints a stable, versioned JSON inventory of the operations supported by this binary and the boundaries that apply to them. The command is additive: it does not change the output or argument behavior of existing commands. It runs offline and non-interactively: it does not read configuration, wallets, keystores, journals, or transaction history; does not contact an RPC; does not prompt; and does not sign, broadcast, or spend. The report's `discovery` object records these properties. `astatine capabilities` without `--json` prints a short human-readable pointer to the JSON form.

The top-level schema is `astatine-capabilities-v1` with `schema_version` 1. Schema version 1 is unreleased as of 2026-12-06. Consumers should require that identity and ignore unknown fields; after publication, version 1 changes are additive. The `contract` object records `compatibility`, `operation_set`, `operation_absence`, and `unknown_fields`. Compatibility is additive only after the first publication of this schema; the unreleased schema is still being corrected. `operations` lists documented leaf command shapes for this build; parent groups (`wallet`, `network`, `get`, and `set`) appear through their leaf operations. `operation_absence` is `not_asserted`: absence from `operations` is not a claim that a command is unavailable, and `boundaries` is authoritative for explicit limitations.

`miner_version` is the self-reported package version and matches `astatine --version`; it is not release provenance. `build` reports `reported_repository`, an optional compile-time `reported_revision` (`unknown` when not supplied), `reported_revision_source`, `release_identity: unverified`, and `verification: external_required`. The revision is read from the optional `ASTATINE_SOURCE_REVISION` compile-time environment variable; it is self-reported and is not authenticated. Version, revision, tag, artifact, source checkout, and build provenance must be verified externally. The report never infers that a build is an official release from its version or revision.

`consent.capabilities_endpoint_grants_authority` is false, and `consent.operator_presence` is `unverified`. The capabilities endpoint does not grant spending or signing authority. Terminal prompts verify input transport, not human presence: a same-OS-user process able to allocate a PTY and supply inputs or a password can satisfy them. The interface does not attest that a human supplied terminal input.

Each operation's `access` records its scope and effects:

- `network` is `none` or `rpc`; `network_scope` is `none`, `rpc`, or `verified_testnet_mining_deployment`.
- `wallet` is `none`, `public_address`, `create_or_import`, `secret_material`, or `unlock`; `wallet_unlock` is `not_required`, `controlling_terminal_when_signing`, or `controlling_terminal_when_entering_wallet_secrets`.
- `local_state` is `none`, `read`, or `read_write`; `explicit_output_file` marks the optional benchmark report path.
- `interactive` is `none`, `conditional`, or `required`; `spending` means an immediate transaction or spend; `future_authority` means the command can persist spending authority for later runs.
- `spending_confirmation` is `none`, `conditional`, or `required`; `authorization` is `none`, `local_operator`, or `persisted_policy_or_interactive_confirmation`.

`json_output` is `none`, `stdout`, or `optional_file`. A boundary's `availability` is `operator_only` or `unavailable`. For configuration-reading legacy commands (`get_rpc`, human `status`, `rewards`, `nodes`, `compute_only_mine`, and `wallet_address`), `local_state: read_write` reflects configuration-directory metadata repair that may occur through `ConfigStore::load`, such as Unix chmod to `0700`; `wallet_address` may additionally create or restrict the private wallet directory through `read_keystore`. Such metadata repair does not imply configuration content changes, whereas other `read_write` operations, including `init`, `set_rpc`, and `network_use`, can modify configuration content. `status_json` remains `read` and uses the validation-only loader. The `status_json` operation is available read-only and emits `astatine-status-v1`; see [Structured status](#structured-status).

`spending` is an immediate-cost flag: `init` creates no transaction (`spending: false`) but can persist future authority (`future_authority: true`), while paid `mine` can spend immediately (`spending: true`). `init` remains interactive for setup prompts, but its `spending_confirmation` is conditional: an unchanged wallet and matching per-run policy are not re-approved, while a changed wallet or policy triggers a paid-consent prompt. An already-approved schema-v2 per-run policy can open a full safe-cap run without another spending-consent prompt; reduced caps and legacy schema-v1 session changes still require interactive confirmation. Wallet unlock uses a controlling-terminal hidden prompt when signing. `--new-session` is mode-dependent: it prompts in legacy schema-v1 mode and uses the persisted policy in approved per-run mode. `mine --compute-only` requires the configured public wallet address and a verified Testnet mining deployment, but does not unlock the wallet, sign, or spend.

As of 2026-12-06, this branch is unreleased. The local `v0.1.0-testnet.9` tag resolves to source commit `58001299fa6f5d4f96ee215347ea23ecfe79ee37`, which predates `astatine capabilities` and `astatine status --json`; no claim is made about the contents of any published or downloaded binary. The package version was `0.1.0-testnet.9` at that tag. The package version is now `0.1.0-testnet.10` (release-candidate prep on this branch: no tag, no publish, no downloadable assets yet); the bumped version does not establish release provenance or show that this branch was released.

### Structured status

`astatine status --json` emits the unreleased `astatine-status-v1` schema with `schema_version` 1. The existing `astatine status` human output is unchanged. The JSON interface is a one-shot selected-RPC read: it does not prompt, sign, broadcast, or spend, and it accepts no output-path argument. Its configuration read is validation-only: if the data root exists, it must be a real private directory (exactly `0700` on Unix) and is validated before defaults are used; final-component symlinks and Windows reparse points are rejected, while ancestor path components are followed and may be swapped concurrently; unsafe permissions, non-directories, oversized files, or invalid configuration fail closed before RPC, as does an existing root on an unsupported platform. A truly absent root returns defaults without creating anything, and an absent configuration under a valid root also returns defaults without creating a file. The read performs no explicit configuration creation, deletion, chmod, ACL repair, or config content modification; filesystem reads may update access times. Unix mode checks do not verify owner identity or extended ACL confidentiality. Windows validation reuses the existing private-ACL and reparse checks; Windows execution of this read-only path is not qualified on this branch. Path-based validation does not claim full TOCTOU protection against concurrent parent-directory swaps.

The report includes:

- `attempt_started_at` and `observed_at` as integer Unix seconds with the explicit `seconds_since_unix_epoch_utc` unit. `observed_at` is captured after a successful snapshot; it is null when no snapshot was observed. `block.age_seconds` is computed from that observed time and is null when the clock or a future block timestamp makes the age unknown.
- The configured `network` and chain ID, plus selected-RPC `block` number, hash, timestamp, age, and `finality: unverified`. `network.source` is `default_configuration` when defaults were used because no configuration exists, `local_configuration` when read from a valid configuration file, and `unavailable` when configuration loading failed. The source describes configuration selection, not RPC authenticity.
- `wallet.selection` is `selected`, `not_selected`, or `unknown`; the public `wallet.address` is preserved for RPC or snapshot failures after a configured address was parsed, while configuration failures before parsing report `unknown`.
- `balances.native` / `balances.ast` as decimal integer strings in base units. Native balances use `wei` with 18 decimals; AST balances use `token_base_units` with the token's configured decimals. Values are never JSON floats.
- `miner_process.state` and `transactions.state` set to `unknown` with `not_provided_by_one_shot_status`; this status command does not inspect or report a running miner process or transaction journal state.
- `rewards.state` set to `not_inferred`; a wallet AST token balance is not per-window reward attribution or earnings.
- `observation` identifying the source as the selected primary RPC with unauthenticated trust, unverified finality, no independent proof, and stale status `not_assessed`. JSON status contacts the selected primary RPC only; it does not initialize or contact the configured bundled archival endpoint. Human `status` retains its existing behavior.
- Per-node status, work-window data, and public candidate details, with verification booleans and sanitized unavailable markers.

Configuration, RPC, and snapshot failures still emit pure JSON on stdout with `ok: false`, `attempt_started_at`, `observed_at: null`, a stable `error.stage` / `error.code` / safe message, and a nonzero exit status; raw error chains and RPC URLs are not included. The report's schema is additive only after its first publication. This branch remains unreleased; the local `v0.1.0-testnet.9` tag resolves to pre-branch source, and no claim is made about the contents of any published or downloaded binary.

`astatine init` configures the wallet, network, RPC, CPU budget, reserve, authorization ceiling, and confirmation depth. New installs use a 1 INJ per-run ceiling by default; `astatine init --spending-limit-inj AMOUNT` changes the saved ceiling. During init, the owner approves a persistent policy bound to the selected wallet and network. Each later explicit paid `astatine mine` invocation automatically creates one fresh run session under that policy when the confirmed balance can cover the full configured ceiling after the reserve and unresolved liabilities; a full-ceiling run needs no additional prompt. If the safe cap is lower, the miner asks for consent to use a temporary, rounded-down cap. The locked journal and balance are rechecked before session creation, so a second prompt can occur if that recheck lowers the safe cap again. Reduced caps are not written back to configuration and never grow during a run. Multiple runs can spend more than one run's cap in aggregate. Changing the approved ceiling, reserve, wallet, network, or policy requires explicit reauthorization. Existing schema-v1 accounts retain legacy cumulative-session behavior until the owner explicitly migrates with `astatine init --per-run-sessions` or accepts the interactive migration prompt. `astatine mine --compute-only` hashes verified work without unlocking, signing, changing a session, or broadcasting. In per-run mode, unresolved transactions remain journaled and are reconciled read-only while live hashing and fresh-run signing continue; any new send still requires a distinct pending nonce, sufficient balance after all reserved exposure, and remaining run cap. When a signed transaction owns the wallet's next canonical nonce but has no receipt, the miner may replay only its exact journaled bytes in a bounded schedule; it never signs a different intent at that nonce, never reuses the nonce for new work, and never refunds the reserved exposure. `astatine recover` can reconcile unresolved transactions from a closed per-run session without reopening it, and never unlocks, signs, or broadcasts. Prior maximum authorization is never refunded. Historical reward reconciliation runs in the background so live proof work can continue while older events are checked against the selected RPC. Interactive terminals use a subtle spinner, while redirected output uses plain-text progress. The mining dashboard shows live node state, RPC-reported INJ and AST balances, RPC-reported rewards for the current invocation, hashrate, transaction state, current-run maximum authorization, remaining run allowance, and RPC-reported actual cost. It distinguishes proof checking, signed-but-not-yet-broadcast, broadcast/confirmation, chain waiting, required/retrying finalization, and policy-blocked finalization. When every selected window is expired, it immediately explains that 0 H/s is expected while finalization proceeds. Finalizations are submitted for asynchronous receipt observation, so one withheld receipt does not serialize unrelated nodes; every broadcast transaction still verifies its receipt and canonical finalization events before its outcome is recorded. Autonomous mining retains the best queued proof per node in a bounded inbox, revalidates it against current work, and reports bounded per-node proof-pipeline counters on exit. Use `--nodes 1,3,5` to restrict mining to selected nodes.

Legacy schema-v1 accounts retain the existing recovery gate: unresolved transactions block paid mining until `astatine recover` completes. Non-blocking recovery alongside a fresh paid run applies only after explicit migration to schema-v2 per-run mode.

Finalization intents are deduplicated by miner contract, node, and window across the authenticated journal, session history, and transaction archives. An unresolved or successful prior attempt is never signed again. Finalization transactions are broadcast without blocking the mining coordinator on their receipts; the journal monitor observes inclusion, canonical finalization events, and confirmations. A finalization whose transaction is still visible to the selected RPC pool and whose pending nonce has advanced therefore cannot serialize unrelated nodes. One retry is permitted only after a confirmed revert is revalidated against its canonical receipt and a fresh snapshot still reports that same window finalizable; uncertain, replaced, missing, or reorged attempts stay reserved and are not blindly resent. If a signed transaction owns the wallet's next canonical nonce but has no receipt, only that exact signed transaction may be replayed, within a bounded schedule, and only while a freshly verified snapshot still reports the same window finalizable for that node; a transaction already visible in the selected RPC's pool is never broadcast again. After the schedule is exhausted the liability remains reported as blocked instead of being retried forever as transient. Because `finalizeWindow()` carries no window argument, the identical bytes can only finalize whatever window is current when they are included. If the window advanced externally while the transaction was unresolved, automatic replay is refused rather than risking an unintended later-window finalization, even when the pooled transaction is what makes it visible: the liability stays reserved, the wallet's next nonce remains held, and the miner reports that manual wallet recovery is required. The dashboard distinguishes this state from healthy mining. A dropped or stale-finalization head therefore has no automatic nonce release, and because several intents may already be signed behind it, a head that cannot be resolved strands every higher-nonce intent queued behind it; each keeps its reserved exposure, and none is cancelled, replaced, or re-signed. Recovering that wallet is a manual operator step. The manual-recovery classification is process-local: a restart re-evaluates the same guards and may resume identical replay, but never signs a different intent or nonce. Reconstructing the exact bytes after a restart assumes the original priority fee was zero, so a nonzero historical tip fails the hash comparison instead of producing a different transaction. On the deployment's Injective Testnet RPCs the miner's quoted priority fee is zero, and the observed miner transactions carry a zero tip; if the selected RPC does not answer `eth_maxPriorityFeePerGas` and the miner falls back to `eth_gasPrice`, the signed transaction carries a nonzero tip and therefore cannot be replayed automatically after a restart.

### Manual wallet recovery

A wallet shown as `MANUAL WALLET RECOVERY`, or a diagnostic with `manual_intervention_required=true`, is fail-closed: the miner will not sign a different intent at that nonce, and it will not cancel, replace, refund, or blindly rebroadcast the liability. Recovering it is an operator decision:

1. Stop the miner for that wallet and leave the journal in place. Do not delete, truncate, or hand-edit it, and do not start a new session for the same wallet to get around the block; the reserved maximum exposure is still recorded.
2. Record `node`, `window`, `nonce`, `pending_nonce`, `hash`, and `reason` from the diagnostic line or the dashboard.
3. Verify the reported hash against a source you trust independently of the miner's configured RPC, such as a block explorer or your own node. If the transaction is included, `astatine recover` settles the liability and no manual step is needed.
4. If it is not included and its window has advanced, the exact signed bytes can no longer be replayed safely, because `finalizeWindow()` carries no window argument and would act on whatever window is current. The nonce stays held and every higher nonce stays queued behind it. Resolve that nonce deliberately outside the miner, or escalate with the recorded fields before taking any action that involves the wallet key.
5. Re-run `astatine recover` after the nonce is consumed. It remains read-only: it never unlocks, signs, or broadcasts, and it does not clear a reserved liability by itself.

`astatine wallet address` prints the validated address and a scannable QR code in interactive terminals; redirected output remains plain text. Standalone `astatine wallet create` and `astatine wallet import` cannot replace the selected wallet while a paid session is open or transaction recovery/session transition is pending. Use `astatine init` to stage a wallet change with its own explicit spending-session approval.

Automatic AST reward forwarding remains disabled. Passing `--send-rewards-to ADDRESS` is rejected with an explanation: a selected RPC can fabricate a mutually consistent proof receipt, payout events, balances, and confirmations, which could otherwise authorize a real AST transfer from the mining wallet. Reward reconciliation and the `MINED` display remain available, but they are based on selected-RPC data and are not independent proof of payout. Verify a reward through an independent trusted source before making any manual transfer.

Set `ASTATINE_HISTORY_PROFILE=1` before `astatine mine` (or `$env:ASTATINE_HISTORY_PROFILE='1'` in PowerShell) to print aggregate history profiling at startup and shutdown for developer diagnostics. The profile contains counters and timings only. Normal startup continues to display actionable transaction/RPC warnings and the background reward-verification status without the aggregate dump.

Wallet creation requires an interactive terminal and refuses redirected or non-interactive creation before generating a recovery phrase. Use a private, trusted terminal without session recording. An SSH PTY can still be recorded by a malicious host; terminal detection, encrypted storage, and memory zeroization do not protect a wallet from its host operator.

Consent prompts fail closed when input is unavailable. EOF or a closed stdin is treated as an empty answer: new-session, per-run-policy, and reduced-limit approvals default to no, and wallet backup confirmation rejects anything other than the exact confirmation text. Paid authorization consent additionally requires both stdin and stdout to be interactive terminals; redirected input or output, pipes, and non-interactive runners fail closed before a session is resumed, created, or signed. This covers legacy-session resume, `--new-session`, per-run policy approval, wallet selection for per-run sessions, init session transitions, and reduced caps. Compute-only mining and read-only recovery do not request paid consent. The reduced-limit prompt still requires an explicit `y` or `yes`; its prompt text and interactive flow are unchanged. Redirected output disables the full-screen dashboard, and startup progress falls back to plain lines.

New encrypted Ethereum V3 keystores require passwords of at least 12 Unicode characters and at most 1024 bytes. Input is hidden and confirmed. A brief, non-blocking warning recommends a longer unique passphrase when fewer than 16 characters are chosen. Importing an external V3 keystore first uses its original password to validate the key and address, then requires a new confirmed password and encrypts the same key with Astatine's local scrypt profile. The external file is left unchanged. Existing local keystores remain unlockable with their existing passwords and are not silently rewritten during unlock.

**Transaction costs and authorization cap:** Each proof submission, including a competitive improvement within the same window, pays a `0.003 INJ` fee. A proof overtaken between preflight and inclusion may still consume that fee and gas without changing the incumbent. Finalizing a window consumes INJ gas, including when the window is empty or another miner wins. For every signed transaction, Astatine durably charges `gas_limit × max_fee_per_gas + transaction_value` against the current run cap before producing the signature. That maximum authorization is never refunded or reduced by RPC receipts, reported gas usage, or a completed transaction. Unresolved exposure remains reserved across runs and reduces the next run's available cap. The dashboard separates maximum authorized exposure from RPC-reported actual costs. A zero cap disables signing. Schema-v1 accounts retain cumulative session behavior until explicitly migrated; `--new-session` remains available for that legacy mode. Mainnet transaction signing is disabled.

Journal schema v10 authenticates the full journal with HMAC-SHA-256 and keeps its key and latest revision checkpoint in the OS credential store: macOS Keychain, Windows Credential Manager, or the Linux Secret Service. The authenticated journal now also carries the approved per-run policy identity (network/chain, wallet, ceiling, and reserve). Schema-v9 journals migrate without changing existing session counters or transaction liabilities. The credential store must be available; Linux headless systems need an unlocked Secret Service session. A missing, unavailable, or mismatched journal/checkpoint fails closed and does not create an empty journal or fresh allowance. Restoring an older journal is rejected while its matching credential-store checkpoint remains intact. The checkpoint is not a hardware monotonic counter: rolling back or compromising both the journal and the OS credential store, or malware running as the same OS user, is outside this protection. Restore a matching trusted journal and credential-store backup if integrity validation fails.

During the first authenticated journal migration, an active positive-cap legacy session is conservatively charged its full cap. A legacy schema-v1 configuration keeps the existing rule that unresolved transactions require read-only recovery before a new paid session. After explicit migration to schema-v2 per-run mode, unresolved transactions remain attached to their original session and maximum liabilities while a separately approved run may proceed only with sufficient balance, reserve, run cap, and a non-conflicting nonce. For an interrupted initialization transition, the previous session is sealed separately while the proposed session's zero authorization counter is preserved. Already-closed historical session-history entries retain their recorded cumulative authorization counters; they cannot be resumed or silently used to grant fresh spending authorization. New legacy-mode paid runs require explicit session approval; schema-v2 runs use the policy approved during init and prompt only when a reduced safe cap is needed. Authorized exposure records the maximum amount reserved before signing, not actual INJ spent; receipt-reported actual costs are tracked separately and never refund or reduce that authorization. v1-v6 active-session accounting is reconstructed from retained transactions, pending reservations, and validated archives where available; historical sessions without counters are initialized conservatively. Missing or inconsistent v7/v8 counters are rejected. Each run has its own cap; this is not a lifetime spending limit.

The v2 credential checkpoint stores the journal revision and authenticated-state digest, and its OS credential entry is scoped to the SHA-256 identity of the canonical configuration data-root path. Keep that path unchanged when upgrading. Copying or moving the configuration tree, changing `XDG_CONFIG_HOME`, or restoring only `journal.json` does not transfer its checkpoint and fails closed; the application does not create a replacement key or allowance. For backup recovery, restore the matching journal and credential-store entry together at the original canonical data root. If that credential entry is unavailable, do not delete the journal or keyring entry; mining and recovery remain blocked until a trusted matching backup is restored. Compute-only mining does not open the transaction manager and remains available. Earlier unpublished v9 candidate checkpoints that did not authenticate the revision are not silently upgraded or reset; Testnet.13 v7/v8 journals follow the conservative migration above.

### Rented GPU servers and containers

Treat third-party GPU hosts, including rented Clore AI servers, as untrusted unless you independently trust their operator and operating system. A host operator or compromised host can observe an SSH terminal, mounted files, an unlocked credential service, and process memory. Encrypted keystores, file permissions, and zeroization do not protect an unlocked wallet from that host. GPU result verification does not provide key confidentiality or host integrity.

**Never put wallet private keys, mnemonic phrases, keystore passwords, or journal authentication secrets in Docker environment variables, startup commands, or container images.** Do not automate wallet unlocking or unattended transaction signing. Use wallet-free GPU discovery, self-tests, or benchmarks when the host is not trusted with signing authority.

An encrypted keystore alone is not sufficient for paid operation: Linux also requires an available, unlocked Secret Service for the separately stored journal authentication key and checkpoint, and interactive wallet unlocking. The journal is authenticated, not encrypted. An ephemeral headless container may lack a controlling terminal or a usable Secret Service and can lose its journal or credential-store state on restart; it is not a safe unattended signing setup. Restart and recovery require the matching trusted journal and credential-store entry at the original canonical data-root path. Losing either blocks mining and recovery; restoring or compromising both can defeat software rollback detection. Do not delete or reset state to bypass a failure.

Compatibility of a legacy v8 interrupted-init transition with no previous session remains unverified against a historically released writer. That migration shape is not qualified for this release; preserve existing configuration, journal and checkpoint state and obtain qualified recovery guidance rather than deleting or reinitializing them to bypass a refusal.

A valid authenticated journal with an older revision is reported as rollback; an authentication failure is reported separately without guessing whether corruption was accidental or intentional. The checkpoint is software anti-rollback protection, not a hardware monotonic counter; restoring or compromising both the journal and its OS credential-store entry is outside the guarantee.

## RPC Configuration & Trust

Astatine uses the selected network’s RPC URL from the bundled deployment manifest by default. The bundled Testnet primary is `https://k8s.testnet.json-rpc.injective.network/`. You do not need to operate an RPC node. `astatine init` displays the active network’s bundled default and lets you enter a custom RPC; pressing Enter keeps the current selection. Re-running setup keeps an existing custom RPC unless you change it.

View or change the current network’s selection:

```sh
astatine get rpc
astatine set rpc
astatine set rpc https://my-trusted-rpc.example.com
astatine set rpc default
```

PowerShell uses the same commands with `astatine.exe`:

```powershell
astatine.exe get rpc
astatine.exe set rpc
astatine.exe set rpc https://my-trusted-rpc.example.com
astatine.exe set rpc default
```

Use `--network testnet` or `--network mainnet` on `get rpc` and `set rpc` to
inspect or change that network’s override without changing the selected network.
`astatine init --rpc https://my-trusted-rpc.example.com` validates and saves an
override for the selected network. `astatine set rpc` without a URL is
interactive; type `default` to restore the bundled endpoint. A remote endpoint
must use HTTPS and return the selected network’s expected chain ID. HTTP is
accepted only for local loopback development endpoints. URL credentials are not
accepted; paths and query parameters are redacted in CLI output because some
providers use them for API tokens.

Astatine trusts the selected RPC provider for blockchain state, receipts and
reward evidence; it does not cryptographically authenticate all RPC data. A
malicious or compromised provider can return false work, transaction, receipt or
reward information. Automatic AST reward forwarding is disabled because such
false reward evidence must not authorize a transfer. The bundled archival
endpoint is only a historical-log fallback with the bundled primary. It is not
silently substituted when a custom primary is selected. The local session
authorization cap does not depend on receipt correctness: receipts never
replenish signing authority. Journal changes and stale snapshots are rejected
when the OS credential-store checkpoint is intact. The credential store itself
is the trust boundary; it does not provide hardware-backed anti-rollback if the
entire user credential store is also restored or compromised.

A dishonest selected RPC can also make still-live transactions appear settled and supply false balances for later runs, undermining unresolved-liability, nonce and reserve calculations across runs. The original run's authorization remains charged, but per-run caps are not a lifetime wallet-loss guarantee or an independent proof of reserves. False work or chain state can cause submissions to consume the approved proof fee and gas without a reward. These are accepted selected-provider trust boundaries, not fixed by local hashing or journal authentication.

## Bundled Testnet deployment

The bundled Testnet manifest pins chain `1439`, the AST token `0x32F22e020C9d76B6d3019034283Ac6392Af5c4d9`, nine miner contracts, and their configured Genesis Coordinator. The miner candidate source commit is `2daaf73695e27d8eaa7ba6d8a5ebd0547097afe8` (tree `aa840fcd93c580fb81b90cb09fac7d8d4faf80bf`), and the Coordinator candidate source commit is `c710b4d7add5f10de326487d0ff851eb926499c6`; the historical deployment checkout is not established, and these candidate commits are not claimed to be that checkout. Startup verifies runtime hashes, token identity, miner configuration and current governance/revenue role state, the `0.003 INJ` submission fee, and the Coordinator's configured owner, token, and ordered node list. The deployed miners are already active; the CLI never activates Genesis. Inactive or unstarted nodes still display `WAIT GENESIS`. Mainnet remains read-only.

The [Testnet.9 source provenance preparation record](support/release/SOURCE_PROVENANCE-v0.1.0-testnet.9.md) reuses the verified [`v0.1.0-testnet.8` deployment evidence](support/release/SOURCE_PROVENANCE-v0.1.0-testnet.8.md) and records no new deployment; the `.8` record describes the recorded source and bytecode comparisons and their evidence limitations.

## Repository checks

Verify any release through its authenticated release record and the platform procedures in the [macOS ARM64 guide](MACOS_ARM64.md), [Linux x86_64 guide](LINUX_X86_64.md), and [Windows x86_64 guide](WINDOWS_X86_64.md). The [protected release workflow](.github/workflows/release.yml) creates and verifies a draft only; it does not auto-publish. For `v0.1.0-testnet.9` the protected `release` environment uses an explicit owner self-approval policy: reviewer and deployment initiator may be the same owner account (`emyrinj`, immutable numeric GitHub id `86115037`), `prevent_self_review` is false, administrator bypass is disabled, and the deployment policy is the exact tag. This removes independent review and separation of duties; that security tradeoff and its residual owner-account risk are documented in the release notes. The workflow verifies the environment, exact tag, split tag creation/immutability rulesets, canonical repository, and exact-commit main CI, and fails closed if controls are absent. GitHub only returns ruleset bypass actors to a caller with write access to the ruleset; whether the default workflow token has that access is not established here. An absent bypass field is not a silent pass: preflight prints a manual-verification-required notice and continues on structural fields, and the owner must perform the authoritative live check before dispatch and publication. No token or secret is added. The live environment and rulesets are not changed by the repository; the owner verifies them before dispatch, and a controlled runtime or authorized admin-visible verification path is required where GitHub withholds the bypass actor. Before dispatch, release authority must be restricted to the owner/admin; if that cannot be established, do not dispatch. An owner/admin must confirm `GET /repos/{owner}/{repo}/immutable-releases` is enabled before draft creation and recheck it immediately before publication. Manual publication also requires confirming the tag still resolves to the authenticated source commit, rechecking every draft asset digest and size, and verifying the release and every asset afterward. Draft assets are mutable by repository writers, so draft creation is not final. Workflow configuration is not evidence that it has run or that a release has been published; the live read-only release query cited above is the current hosting evidence for `v0.1.0-testnet.9`. The `.9` release-intent and `.9`-only `RUSTSEC-2026-0387` advisory acceptance records in `support/release` describe the earlier draft state; they are historical records, are not rewritten here, and do not establish artifact authenticity or current hosting state beyond the live query.

`.github/workflows/ci.yml` runs formatting, `cargo check`, test compilation with `cargo test --no-run`, clippy with `-D warnings`, release builds on five native targets with safe CLI smoke tests (`--version`, `--help`, `mine --help`), the CUDA PTX reproduction on Linux x86_64 (requires Docker), and the dependency policy: `cargo deny`, `cargo audit` with the documented RUSTSEC-2026-0387 exception, a guard that keeps the vulnerable optional `crypto-bigint 0.5.5` out of the active graph, and a byte comparison of regenerated third-party notices. A separate Linux job runs the non-ignored unit-test suite in an isolated temporary `HOME` with a deliberately unavailable Secret Service bus. It skips the native credential-store test by name and leaves Anvil, physical-GPU, and native-keyring opt-in tests unset. For `v0.1.0-testnet.9`, `support/dependency-policy.md` records that the lockfile selects the patched `rustix 1.1.6`, so `RUSTSEC-2026-0486` is resolved without a suppression; `RUSTSEC-2026-0387` remains an inactive `crypto-bigint 0.5.5` lock entry under the existing guarded exception. The `.9` advisory acceptance is limited to `RUSTSEC-2026-0387`; `RUSTSEC-2026-0486` is resolved by `rustix 1.1.6` and is not part of the acceptance; the five unmaintained advisories remain informational warnings. The `.8` acceptance is not reused, unignored `cargo audit` still fails, and no audit-clean or binary-absence status is claimed. CI does not publish or create releases; the protected workflow is separate and draft-only. The live read-only release query cited above records the observed `.9` publication; it is hosting evidence, not proof of workflow execution or artifact authenticity.

`.github/workflows/linux-native-qualification.yml` is the separate Phase B qualification workflow for Ubuntu 24.04 x86_64. It pins Rust `1.94.1` and uses `--locked` for every Cargo command. Its `secret-service` matrix covers four isolated modes, including a live provider with no default collection: an unlocked disposable GNOME Keyring with the test-only `ASTATINE_REQUIRE_NATIVE_CREDENTIAL_STORE=1` and `ASTATINE_DISPOSABLE_CREDENTIAL_STORE=1` markers (credential-entry persistence and child-process reads), a provider that is deliberately restarted without its password and verified locked, and a private bus with no Secret Service provider or activation. Each state uses an isolated `HOME`, `XDG_*`, `TMPDIR`, and a private D-Bus session; the disposable keyring password is read from stdin and never logged. A `signals-pty` job exercises Linux `SIGHUP`/`SIGINT`/`SIGTERM` prompt cancellation and terminal restoration on disposable PTYs, cross-process journal-lock contention, zero-cap read-only behavior, and spending/exposure guards. An `anvil-lifecycle` job installs only the pinned Foundry `v1.9.0` Anvil release: archive SHA-256 `8d17599b42e3139f1a9c171be3798c4ed8e743ae17b84cc3435e57bf2a51ae99`, source commit `6056c5845d34205a83cf7108042adb137325c9df`, and the version banner must report that commit. Anvil tests use the checked-in bytecode fixtures and bind only to `127.0.0.1`; fixture provenance is rechecked offline before the tests. The `ssh-loopback` job configures an ephemeral loopback-only SSH server and runs production wallet creation and encrypted-keystore import over SSH PTYs, including hidden password input and a fresh-process import using the first imported keystore password. Its lifecycle fixture also tests a real client disconnect, reconnect and native-checkpoint recovery. It checks that the generated import passwords are not echoed; separate local PTY signal tests exercise prompt cancellation and terminal restoration. The configured workflow alone is not evidence of execution: inspect the hosted result for the exact commit. The SSH tests do not establish safety against a hostile host or terminal recorder, remote PTY resize propagation, every signal or cancellation at SSH wallet prompts, or manual Secret Service unlock after container recreation.

For historical execution evidence, the SSH job passed in [Linux qualification run 43754320748](https://github.com/Jecta-ai/astatine-miner/actions/runs/43754320748) for commit `54d5890b0c692763c3e70d3571f59a90df1533f3`. That run is not evidence for a different commit or a user's host.

The isolated Secret Service test still checks that an unavailable provider fails closed: checkpoint reads and writes return errors rather than a plaintext fallback, and no journal file is created. The locked state is exercised in the disposable Phase B CI environment; a locked keyring can make the keyring client report no matching entry, so the qualification probe requires the bounded credential-store write to fail and verifies that no journal is created. The provider state is also reproducible locally with the same script. A target host still needs an unlocked Secret Service before paid mining; hosted results apply only to the tested commit and are not proof of the target host's state. The native credential-store persistence test remains `#[ignore]`d by default and is run explicitly by the Phase B workflow; it refuses to access a native store unless `ASTATINE_DISPOSABLE_CREDENTIAL_STORE=1` and `ASTATINE_QUALIFICATION_MODE=provider` are set, and the default suite never points it at a personal keyring. Anvil lifecycle and physical-GPU tests remain `#[ignore]`d in the default suite. The Anvil release Sigstore attestation is recorded in `support/linux/anvil-release.json` but is not verified by the workflow; the archive digest and version-banner commit are enforced. Run `python3 support/verify-fixture-provenance.py` and `python3 -m unittest discover -s support/tests -p 'test_*.py'` for the offline fixture checks. Mining, wallet and RPC commands read and write local state and contact configured endpoints, so run them deliberately; the qualification workflow does not run paid mining, does not contact a public RPC endpoint, and does not use repository credentials.

## License

The miner is licensed under [MIT](LICENSE-MIT). Third-party dependency notices are in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
