#!/usr/bin/env python3
"""Fail-closed Mainnet release gate for ``v0.1.0-mainnet.6``.

Reads only repository files: the Mainnet distribution inventory, the Mainnet
release notes and source-provenance records, the Mainnet security decisions,
``deployments/mainnet.toml``, and the preserved Testnet release records. No
network, build, wallet, mining, or publication operation occurs here.

The gate is intentionally separate from ``support/release/gate.py``. The
Testnet gate and its records are historical and must remain byte-for-byte
intact; a Mainnet record set is additive and is validated here. Loading this
module does not modify the Testnet gate.

Usage:
    python3 -B support/release/mainnet_gate.py [--root DIR] [--json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

INVENTORY_REL = "support/release/mainnet-distribution-inventory.json"
DEPLOYMENT_REL = "deployments/mainnet.toml"
CARGO_TOML_REL = "Cargo.toml"
NOTES_REL = "support/release/RELEASE_NOTES-v0.1.0-mainnet.6.md"
PROVENANCE_REL = "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.6.md"
SECURITY_REL = "docs/MAINNET_SECURITY_DECISIONS.md"
INSTALL_REL = "docs/MAINNET_INSTALL_AND_UPGRADE.md"

INVENTORY_SCHEMA = "astatine-mainnet-distribution-inventory/v1"
EXPECTED_RELEASE_VERSION = "0.1.0-mainnet.6"
EXPECTED_RELEASE_TAG = "v0.1.0-mainnet.6"
EXPECTED_TAG_POLICY = f"refs/tags/{EXPECTED_RELEASE_TAG}"
EXPECTED_REPOSITORY = "Jecta-ai/astatine-miner"
EXPECTED_PACKAGE_NAME = "astatine-cli-rust"
EXPECTED_CHAIN_ID = 1776
EXPECTED_ZERO_OWNER = "0x0000000000000000000000000000000000000000"
EXPECTED_ORIGINAL_TOKEN_OWNER = "0x2B8b9f9559a9963315A83A4400Da868274Be26C0"
EXPECTED_AUTHORIZED_ON = "2026-12-23"
EXPECTED_ADVISORY_REVALIDATED_ON = "2026-12-23"
EXPECTED_TOKEN = "0x3Edb0925Ea916CB5B97001b68a5e800efef2006e"
EXPECTED_TOKEN_RUNTIME = "0x374e8e354b84990e6fb359b78f1b32e4c56c857facd619ceb223d5ed270b4d1d"
EXPECTED_TOKEN_BANK_DENOM = "factory/inj19w9el92e4xtrx9dg8fzqpk5xsf6tufkqwum47n/AST"
EXPECTED_TOKEN_FACTORY_ADMIN = "inj19w9el92e4xtrx9dg8fzqpk5xsf6tufkqwum47n"
EXPECTED_COORDINATOR = "0x38Eb92F63e0De9495C8C9B17F8F8E46525647e7b"
EXPECTED_CONTROLLER = "0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C"
EXPECTED_INITIAL_REWARD = "1000000000"
EXPECTED_SUBMISSION_FEE = "3000000000000000"
EXPECTED_PHASE1_TARGET = "350000000000000000000"
EXPECTED_NODES = [
    "0xf92D6980087347032ED6a86AD557EC83bF76891d",
    "0xBAFeb47635ff1A9B92Fc3121CC993ae0ecb399f7",
    "0x9ef27bc7048D9b59B00057fdF8cDbD792Fa43e44",
    "0x7C827530eDE8fa5d0C38501ce1bAbE2B48Cfbd69",
    "0x596B7d46ea015fb70Dd1bc0125F2eb0A03cE9CF4",
    "0x3ef5b4a5588c9A955e8d8B32CbaD52668dcfD3DA",
    "0x0876fE93935efF7F37bF425DC326da8c06e065dA",
    "0x64A8b8a513635a7F09AF797B76c25AA099c8F5ee",
    "0xb48bc5f57B352f008baE6044B1A9116C10647536",
]
EXPECTED_ARCHIVES = {
    "macos-arm64": ("astatine-v0.1.0-mainnet.6-macos-arm64.tar.gz", "astatine-v0.1.0-mainnet.6-macos-arm64", "astatine"),
    "linux-x86_64": ("astatine-v0.1.0-mainnet.6-linux-x86_64.tar.gz", "astatine-v0.1.0-mainnet.6-linux-x86_64", "astatine"),
    "windows-x86_64": ("astatine-v0.1.0-mainnet.6-windows-x86_64.zip", "astatine-v0.1.0-mainnet.6-windows-x86_64", "astatine.exe"),
}
EXPECTED_MEMBERS = ["BUILD-INFO.json", "INSTALL.md", "LICENSE-MIT", "THIRD_PARTY_LICENSES.md", "astatine"]
EXPECTED_MEMBERS_WINDOWS = ["BUILD-INFO.json", "INSTALL.md", "LICENSE-MIT", "THIRD_PARTY_LICENSES.md", "astatine.exe"]
EXPECTED_PRESERVED_TESTNET_PATHS = frozenset({
    "support/release/RELEASE_NOTES-v0.1.0-testnet.1.md",
    "support/release/RELEASE_NOTES-v0.1.0-testnet.2.md",
    "support/release/RELEASE_NOTES-v0.1.0-testnet.3.md",
    "support/release/RELEASE_NOTES-v0.1.0-testnet.4.md",
    "support/release/RELEASE_NOTES-v0.1.0-testnet.5.md",
    "support/release/RELEASE_NOTES-v0.1.0-testnet.6.md",
    "support/release/RELEASE_NOTES-v0.1.0-testnet.7.md",
    "support/release/RELEASE_NOTES-v0.1.0-testnet.8.md",
    "support/release/RELEASE_NOTES-v0.1.0-testnet.9.md",
    "support/release/SOURCE_PROVENANCE-v0.1.0-testnet.7.md",
    "support/release/SOURCE_PROVENANCE-v0.1.0-testnet.8.md",
    "support/release/SOURCE_PROVENANCE-v0.1.0-testnet.9.md",
    "support/release/HISTORICAL-v0.1.0-testnet.1.md",
    "support/release/HISTORICAL-v0.1.0-testnet.2.md",
    "support/release/HISTORICAL-v0.1.0-testnet.4.md",
    "support/release/HISTORICAL-v0.1.0-testnet.5.md",
    "support/release/RELEASE_AUDIT-v0.1.0-testnet.4.md",
    "support/release/distribution-inventory.json",
    "tests/fixtures/PROVENANCE.json",
})
EXPECTED_TARGETS = ["aarch64-apple-darwin", "x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"]
EXPECTED_PRESERVED_MAINNET_1_PATHS = frozenset({
    "support/release/RELEASE_NOTES-v0.1.0-mainnet.1.md",
    "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.1.md",
})
EXPECTED_MAINNET_1_STATUS_FRAGMENTS = (
    "tagged-but-undrafted",
    "8bb12f3f02a3c3753f9ffd4a48b5342817f858c1",
    "not moved, deleted, or supplemented",
)

EXPECTED_PRESERVED_MAINNET_2_PATHS = frozenset({
    "support/release/RELEASE_NOTES-v0.1.0-mainnet.2.md",
    "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.2.md",
})
EXPECTED_MAINNET_2_STATUS_FRAGMENTS = (
    "ab2de599db49d4caaa275c724d91235ab84f04be",
    "479002708",
    "unpublished",
    "not moved, deleted, or supplemented",
)

EXPECTED_PRESERVED_MAINNET_3_PATHS = frozenset({
    "support/release/RELEASE_NOTES-v0.1.0-mainnet.3.md",
    "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.3.md",
})
EXPECTED_MAINNET_3_STATUS_FRAGMENTS = (
    "73e6f8d7cae5f974486218db6dbd257e30ed3a46",
    "b4132b8bbd68bce3d2a44d3c11196ea675b473c9",
    "479723903",
    "not moved, deleted, or supplemented",
)

EXPECTED_PRESERVED_MAINNET_4_PATHS = frozenset({
    "support/release/RELEASE_NOTES-v0.1.0-mainnet.4.md",
    "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.4.md",
})
EXPECTED_MAINNET_4_STATUS_FRAGMENTS = (
    "be31a37ad6642834ebea1c6272ba3bf5800cc7dc",
    "not moved, deleted, or supplemented",
)

EXPECTED_PRESERVED_MAINNET_5_PATHS = frozenset({
    "support/release/RELEASE_NOTES-v0.1.0-mainnet.5.md",
    "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.5.md",
})
EXPECTED_MAINNET_5_STATUS_FRAGMENTS = (
    "c341cf8c11bddaad89678fe782b8ddf4d9204bbd",
    "published",
    "immutable",
    "not moved, deleted, or supplemented",
)

ACK_REVENUE = (
    "Mainnet revenueRecipient is the deployed AstatineRevenueController "
    "0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C, not the Testnet fee recipient."
)
ACK_BUYBACK = (
    "Buyback disposal transfers AST to a dead address and does not reduce ERC-20 "
    "totalSupply; it is not a burn."
)
EXPECTED_SOD_TERM = "expires at first publication of v0.1.0-mainnet.6, whichever comes first"
EXPECTED_SOD_SCOPE = (
    "v0.1.0-mainnet.6 only; owner self-approval with no independent second approver; "
    "does NOT authorize Genesis activation, RevenueController Phase 2, or real-INJ "
    "spending beyond the miner operator's own approved cap; not inherited from or "
    "extending the Testnet.9, Mainnet.1, Mainnet.2, Mainnet.3, Mainnet.4, or Mainnet.5 self-approvals; publication itself remains a separate "
    "manual owner action."
)
FORBIDDEN_PLACEHOLDER = "OUTSTANDING \u2014 OWNER INPUT REQUIRED"
NOTES_REQUIRED_FRAGMENTS = (
    "Selecting Mainnet is explicit",
    "does not silently move to Mainnet",
    "AUTHORIZE REAL INJ",
    "v9 is upgraded in place to v10",
    "A Mainnet installation has no legacy journal.",
    "Downgrade compatibility is not guaranteed",
    "Automatic AST reward forwarding remains disabled.",
    "Do not use the Testnet.9 platform guides",
    "not Developer ID signed",
    "not notarized",
    "source-build fallback",
    "does not activate Genesis",
    "zero owner",
    "intentionally renounced",
    "not an advisory-clean claim",
    "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.6.md",
)


class MainnetGateError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise MainnetGateError(message)


def require_object(value: object, label: str) -> dict:
    require(isinstance(value, dict), f"{label} must be an object")
    return value  # type: ignore[return-value]


def require_list(value: object, label: str) -> list:
    require(isinstance(value, list), f"{label} must be a list")
    return value  # type: ignore[return-value]


def require_string(value: object, label: str) -> str:
    require(isinstance(value, str) and bool(value), f"{label} must be a non-empty string")
    return value  # type: ignore[return-value]


def confined_path(root: Path, relative: str) -> Path:
    base = root.resolve()
    path = (root / relative).resolve()
    try:
        path.relative_to(base)
    except ValueError as error:
        raise MainnetGateError(f"path escapes the source root: {relative}") from error
    return path


def read_text(root: Path, relative: str) -> str:
    path = confined_path(root, relative)
    require(path.is_file(), f"missing path: {relative}")
    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as error:
        raise MainnetGateError(f"{relative} is not valid UTF-8") from error


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(root: Path, relative: str) -> str:
    path = confined_path(root, relative)
    require(path.is_file(), f"missing path: {relative}")
    return sha256_bytes(path.read_bytes())


def parse_mainnet_deployment(text: str) -> dict:
    """Parse the flat/keyed subset used by deployments/mainnet.toml."""

    def scalar(raw: str) -> object:
        value = raw.strip()
        if value.startswith('"') and value.endswith('"'):
            return value[1:-1]
        if value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            if not inner:
                return []
            return [scalar(item) for item in inner.split(",")]
        if re.fullmatch(r"-?[0-9]+", value):
            return int(value)
        if value in ("true", "false"):
            return value == "true"
        raise MainnetGateError(f"unsupported TOML scalar: {raw!r}")

    document: dict = {}
    current = document
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[[") and line.endswith("]]"):
            name = line[2:-2].strip()
            require(name, "empty array table name")
            entry: dict = {}
            existing = document.setdefault(name, [])
            require(isinstance(existing, list), f"array table collides with a scalar: {name}")
            existing.append(entry)
            current = entry
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip()
            table: dict = {}
            document[name] = table
            current = table
            continue
        require("=" in line, f"unsupported TOML line {line_number}")
        key, value = line.split("=", 1)
        current[key.strip()] = scalar(value)
    return document


def validate_deployment(inventory: dict, deployment: dict) -> None:
    require(deployment.get("chain-id") == EXPECTED_CHAIN_ID, "deployments/mainnet.toml chain-id must be 1776")
    require(deployment.get("network") == "mainnet", "deployments/mainnet.toml network must be mainnet")
    token = require_object(deployment.get("ast-token"), "deployments/mainnet.toml [ast-token]")
    require(token.get("address") == EXPECTED_TOKEN, "Mainnet AST token address changed")
    require(token.get("name") == "Astatine", "Mainnet AST token name must be Astatine")
    require(token.get("symbol") == "AST", "Mainnet AST symbol must be AST")
    require(token.get("decimals") == 9, "Mainnet AST decimals must be 9")
    require(token.get("total-supply-base-units") == "3000000000000000", "Mainnet AST total supply changed")
    require(token.get("owner") == EXPECTED_ZERO_OWNER, "Mainnet AST token owner must be the renounced zero address")
    require(token.get("runtime-code-hash") == inventory["deployment"]["ast_token"]["runtime_code_hash"], "Mainnet AST token runtime hash changed")
    require(token.get("bank-denom") == inventory["deployment"]["ast_token"]["bank_denom"], "Mainnet AST token bank denom changed")
    require(token.get("token-factory-admin") == inventory["deployment"]["ast_token"]["token_factory_admin"], "Mainnet AST token factory admin changed")
    coordinator = require_object(deployment.get("genesis-coordinator"), "deployments/mainnet.toml [genesis-coordinator]")
    require(coordinator.get("address") == EXPECTED_COORDINATOR, "Mainnet Coordinator address changed")
    require(coordinator.get("expected-ast-token") == EXPECTED_TOKEN, "Mainnet Coordinator token pin changed")
    nodes = require_list(deployment.get("nodes"), "deployments/mainnet.toml nodes")
    require(len(nodes) == 9, "Mainnet manifest must contain exactly nine nodes")
    addresses = [require_object(node, "node").get("address") for node in nodes]
    require(addresses == EXPECTED_NODES, "Mainnet node addresses or audited order changed")
    require([node.get("id") for node in nodes] == list(range(1, 10)), "Mainnet node ids must be 1..9")
    hashes = {node.get("runtime-code-hash") for node in nodes}
    require(hashes == {inventory["deployment"]["node_runtime_code_hash"]}, "Mainnet node runtime hashes changed")
    mining = require_object(deployment.get("miner-config"), "deployments/mainnet.toml [miner-config]")
    require(mining.get("initial-reward-base-units") == EXPECTED_INITIAL_REWARD, "Mainnet initial reward must be 1 AST")
    require(mining.get("revenue-recipient") == EXPECTED_CONTROLLER, "Mainnet revenue recipient must be the deployed controller")
    require(mining.get("retarget-interval") == 120, "Mainnet retarget interval must be 120")
    require(mining.get("window-secs") == 180, "Mainnet window must be 180 seconds")
    require(mining.get("per-node-allocation-base-units") == "327000000000000", "Mainnet per-node allocation changed")
    require(mining.get("total-mining-allocation-base-units") == "2943000000000000", "Mainnet mining allocation changed")
    require(mining.get("other-allocations-base-units") == "57000000000000", "Mainnet other allocation changed")
    require(deployment.get("submission-fee-wei") == int(EXPECTED_SUBMISSION_FEE), "Mainnet submission fee must be 0.003 INJ")
    require(deployment.get("mining-enabled") is True, "Mainnet mining-enabled must be true in the manifest")
    snapshot = require_object(deployment.get("reference-snapshot"), "deployments/mainnet.toml [reference-snapshot]")
    expected_snapshot = inventory["deployment"]["reference_snapshot"]
    require(
        snapshot.get("block-number") == expected_snapshot["block_number"]
        and snapshot.get("block-hash") == expected_snapshot["block_hash"],
        "Mainnet reference snapshot changed",
    )


def validate_security_records(inventory: dict, security_text: str) -> None:
    records = require_object(inventory.get("security_records"), "security_records")
    acknowledged = require_object(records.get("owner_acknowledgements"), "owner_acknowledgements")
    require(acknowledged.get("revenue_recipient") == ACK_REVENUE, "revenueRecipient acknowledgement is not the exact recorded text")
    require(acknowledged.get("buyback_disposal") == ACK_BUYBACK, "buyback disposal acknowledgement is not the exact recorded text")
    require(ACK_REVENUE in security_text, "security decisions must record the revenueRecipient acknowledgement exactly")
    require(ACK_BUYBACK in security_text, "security decisions must record the buyback acknowledgement exactly")

    phase1 = require_object(records.get("phase1_liquidity_target"), "phase1_liquidity_target")
    require(phase1.get("value_wei") == EXPECTED_PHASE1_TARGET, "Phase 1 target must be 350 INJ")
    require(phase1.get("extends_to_replacement_controller") is False, "350 INJ decision must not authorize a replacement controller")
    advisory = require_object(records.get("advisory_acceptance"), "advisory_acceptance")
    require(advisory.get("advisory") == "RUSTSEC-2026-0387", "advisory acceptance must be RUSTSEC-2026-0387 only")
    require(advisory.get("expires_on") == "2027-01-10", "advisory acceptance term must be 2027-01-10")
    require(advisory.get("expires_on_publication") == EXPECTED_RELEASE_TAG, "advisory acceptance must expire on first publication of the exact Mainnet.6 tag")
    require(advisory.get("expires_on_lockfile_or_graph_change") is True, "advisory acceptance must expire on a further lockfile or dependency-graph change")
    require(advisory.get("advisory_clean_claimed") is False, "advisory acceptance must not claim advisory-clean status")
    require(advisory.get("testnet_acceptance_inherited") is False, "Testnet advisory acceptance must not be inherited")
    require(advisory.get("revalidated_on") == EXPECTED_ADVISORY_REVALIDATED_ON, "Mainnet advisory acceptance must record the .6 revalidation date")
    require(advisory.get("guarded_audit_exception_retained") is True, "Mainnet .6 advisory acceptance must retain the existing guarded audit exception")
    require(advisory.get("crypto_bigint_0_5_5_outside_active_graph") is True, "Mainnet .6 advisory acceptance must record that crypto-bigint 0.5.5 is outside the active build graph")
    require(advisory.get("mainnet_1_acceptance_inherited") is False, "Mainnet .1 advisory acceptance must not be inherited")
    require(advisory.get("mainnet_2_acceptance_inherited") is False, "Mainnet .2 advisory acceptance must not be inherited")
    require(advisory.get("mainnet_3_acceptance_inherited") is False, "Mainnet .3 advisory acceptance must not be inherited")
    require(advisory.get("mainnet_4_acceptance_inherited") is False, "Mainnet .4 advisory acceptance must not be inherited by Mainnet.6")
    require(advisory.get("mainnet_5_acceptance_inherited") is False, "Mainnet .5 advisory acceptance must not be inherited by Mainnet.6")
    replay = require_object(records.get("replay_design"), "replay_design")
    require(replay.get("raw_signed_bytes_persisted") is False, "raw signed bytes must not be persisted")
    legacy = require_object(records.get("legacy_schema_v1_residual"), "legacy_schema_v1_residual")
    require(legacy.get("extends_to_new_nonzero_tip_mainnet_transactions") is False, "legacy residual must not extend to new Mainnet transactions")

    sod = require_object(records.get("separation_of_duties"), "separation_of_duties")
    require(sod.get("model") == "OWNER SELF-APPROVAL", "Mainnet separation of duties must select owner self-approval")
    require(sod.get("mainnet_specific") is True, "separation-of-duties decision must be Mainnet-specific")
    require(sod.get("inherited_from_testnet_9") is False, "separation-of-duties decision must not be inherited from Testnet .9")
    require(sod.get("inherited_from_mainnet_1") is False, "separation-of-duties decision must not be inherited from Mainnet .1")
    require(sod.get("inherited_from_mainnet_2") is False, "separation-of-duties decision must not be inherited from Mainnet .2")
    require(sod.get("inherited_from_mainnet_3") is False, "separation-of-duties decision must not be inherited from Mainnet .3")
    require(sod.get("inherited_from_mainnet_4") is False, "separation-of-duties decision must not be inherited from Mainnet .4")
    require(sod.get("inherited_from_mainnet_5") is False, "separation-of-duties decision must not be inherited from Mainnet .5")
    require(sod.get("time_bounded") is True, "separation-of-duties decision must be time-bounded")
    # Dual-mode term status: RECORDED only after explicit owner confirmation
    # of the prepared .4 term/scope. While OUTSTANDING, records validation
    # passes but the gate reports no release-intent authorization, so the
    # packager (which requires that authorization) fails closed.
    term_status = sod.get("term_status")
    require(term_status in ("RECORDED", "OUTSTANDING"), "time-bound term status must be RECORDED or OUTSTANDING")
    # The inventory status must match the security document's own labels and
    # date. An inventory claiming RECORDED while the document still carries
    # prepared/outstanding language (or a different recording date) fails
    # closed, as does an OUTSTANDING inventory contradicted by recorded
    # labels in the document.
    normalized_security = " ".join(security_text.split())
    if term_status == "RECORDED":
        require("Time bound (recorded verbatim):" in security_text, "security decisions must label the time bound as recorded")
        require("Scope (recorded verbatim):" in security_text, "security decisions must label the scope as recorded")
        for pending_phrase in ("outstanding owner confirmation", "prepared verbatim", "TERM OUTSTANDING"):
            require(pending_phrase.lower() not in normalized_security.lower(), "security decisions still carry outstanding-term language while the inventory claims RECORDED")
        intent_for_date = require_object(inventory.get("release_intent"), "release_intent")
        authorized_on = require_string(intent_for_date.get("authorized_on"), "release_intent.authorized_on")
        require(authorized_on == EXPECTED_AUTHORIZED_ON, f"release_intent.authorized_on must be exactly {EXPECTED_AUTHORIZED_ON!r} for Mainnet.6")
        require(f"recorded on `{authorized_on}`" in normalized_security, "security decisions must record the same authorization date as the inventory")
    else:
        require("Time bound (prepared verbatim" in security_text, "security decisions must label the time bound as prepared while confirmation is outstanding")
        require("Scope (prepared verbatim" in security_text, "security decisions must label the scope as prepared while confirmation is outstanding")
        require("recorded verbatim" not in normalized_security.lower(), "security decisions must not claim a recorded term while the inventory is OUTSTANDING")
    require(sod.get("term_date_or_event") == EXPECTED_SOD_TERM, "Mainnet self-approval time bound changed")
    require(sod.get("scope") == EXPECTED_SOD_SCOPE, "Mainnet self-approval scope changed")
    require(EXPECTED_SOD_TERM in security_text, "security decisions must record the exact time bound")
    require(EXPECTED_SOD_SCOPE in security_text, "security decisions must record the exact scope")
    require("OWNER SELF-APPROVAL" in security_text, "security decisions must record the selected model")
    require("not inherited" in security_text, "security decisions must state the decision is not inherited")
    require(FORBIDDEN_PLACEHOLDER not in security_text, "an outstanding-term placeholder remains in the security decisions")


def validate_release_evidence(root: Path, inventory: dict) -> None:
    evidence = require_object(inventory.get("release_evidence"), "release_evidence")
    expected = {
        "release_notes": NOTES_REL,
        "source_provenance": PROVENANCE_REL,
        "security_decisions": SECURITY_REL,
        "install_guide": INSTALL_REL,
    }
    for key, relative in expected.items():
        record = require_object(evidence.get(key), f"release_evidence.{key}")
        require(record.get("path") == relative, f"release_evidence.{key} path must be {relative}")
        require(
            sha256_file(root, relative) == record.get("sha256"),
            f"{relative} changed; update the reviewed Mainnet inventory hash deliberately",
        )
    notes = read_text(root, NOTES_REL)
    lowered = notes.lower()
    for fragment in NOTES_REQUIRED_FRAGMENTS:
        require(fragment.lower() in lowered, f"Mainnet release notes missing required disclosure: {fragment}")
    require("1776" in notes and EXPECTED_TOKEN in notes, "Mainnet release notes must record chain 1776 and the AST token")
    require("350" in notes and "0.003" in notes, "Mainnet release notes must record the 350 INJ target and 0.003 INJ fee")
    require("Genesis is inactive" in notes, "Mainnet release notes must state Genesis is inactive")
    require("v0.1.0-testnet" not in notes, "Mainnet release notes must not reference a Testnet tag")
    require("astatine-v0.1.0-testnet" not in notes, "Mainnet release notes must not reference a Testnet asset")
    require("SOURCE_PROVENANCE-v0.1.0-mainnet.6.md" in notes, "Mainnet release notes must link the .6 source provenance record")
    require("github.com/Jecta-ai/astatine-miner/blob/v0.1.0-mainnet.6/support/release/" in notes, "Mainnet release notes must use the support/release provenance path")


def validate_distribution(inventory: dict) -> None:
    distribution = require_object(inventory.get("distribution"), "distribution")
    require(require_list(distribution.get("targets"), "distribution.targets") == EXPECTED_TARGETS, "distribution targets changed")
    archives = require_object(distribution.get("archives"), "distribution.archives")
    require(set(archives) == set(EXPECTED_ARCHIVES), "archive set must be exactly the three Mainnet archives")
    for key, (name, root_name, binary) in EXPECTED_ARCHIVES.items():
        actual = require_object(archives.get(key), f"distribution.archives.{key}")
        require(actual.get("name") == name, f"{key} archive name must be {name}")
        require(actual.get("root") == root_name, f"{key} archive root must be {root_name}")
        require(actual.get("binary") == binary, f"{key} archive binary must be {binary}")
    require(require_list(distribution.get("archive_members"), "archive_members") == EXPECTED_MEMBERS, "archive members changed")
    require(
        require_list(distribution.get("archive_members_windows"), "archive_members_windows") == EXPECTED_MEMBERS_WINDOWS,
        "Windows archive members changed",
    )
    require(distribution.get("checksums_asset") == "SHA256SUMS", "checksums asset must be SHA256SUMS")
    require(distribution.get("provenance_asset") == "release-provenance.json", "provenance asset must be release-provenance.json")
    require(require_list(distribution.get("forbidden_globs"), "forbidden_globs") == ["tests/fixtures/**", "**/PROVENANCE.json"], "forbidden globs changed")
    require("--channel mainnet" in require_string(distribution.get("packager"), "packager"), "packager must select the Mainnet channel")


def validate_preserved_mainnet_1(root: Path, inventory: dict) -> None:
    preserved = require_object(inventory.get("preserved_mainnet_1_records"), "preserved_mainnet_1_records")
    status = require_string(preserved.get("status"), "preserved_mainnet_1_records.status").lower()
    for fragment in EXPECTED_MAINNET_1_STATUS_FRAGMENTS:
        require(fragment.lower() in status, f"preserved Mainnet .1 status must record {fragment!r}")
    hashes = require_object(preserved.get("sha256"), "preserved_mainnet_1_records.sha256")
    require(set(hashes) == set(EXPECTED_PRESERVED_MAINNET_1_PATHS), "preserved Mainnet .1 path set changed; use the exact reviewed allowlist")
    for relative, expected in hashes.items():
        require(sha256_file(root, relative) == expected, f"preserved Mainnet .1 record changed: {relative}")


def validate_preserved_mainnet_2(root: Path, inventory: dict) -> None:
    preserved = require_object(inventory.get("preserved_mainnet_2_records"), "preserved_mainnet_2_records")
    status = require_string(preserved.get("status"), "preserved_mainnet_2_records.status").lower()
    for fragment in EXPECTED_MAINNET_2_STATUS_FRAGMENTS:
        require(fragment.lower() in status, f"preserved Mainnet .2 status must record {fragment!r}")
    hashes = require_object(preserved.get("sha256"), "preserved_mainnet_2_records.sha256")
    require(set(hashes) == set(EXPECTED_PRESERVED_MAINNET_2_PATHS), "preserved Mainnet .2 path set changed; use the exact reviewed allowlist")
    for relative, expected in hashes.items():
        require(sha256_file(root, relative) == expected, f"preserved Mainnet .2 record changed: {relative}")


def validate_preserved_mainnet_3(root: Path, inventory: dict) -> None:
    preserved = require_object(inventory.get("preserved_mainnet_3_records"), "preserved_mainnet_3_records")
    status = require_string(preserved.get("status"), "preserved_mainnet_3_records.status").lower()
    for fragment in EXPECTED_MAINNET_3_STATUS_FRAGMENTS:
        require(fragment.lower() in status, f"preserved Mainnet .3 status must record {fragment!r}")
    hashes = require_object(preserved.get("sha256"), "preserved_mainnet_3_records.sha256")
    require(set(hashes) == set(EXPECTED_PRESERVED_MAINNET_3_PATHS), "preserved Mainnet .3 path set changed; use the exact reviewed allowlist")
    for relative, expected in hashes.items():
        require(sha256_file(root, relative) == expected, f"preserved Mainnet .3 record changed: {relative}")


def validate_preserved_mainnet_4(root: Path, inventory: dict) -> None:
    preserved = require_object(inventory.get("preserved_mainnet_4_records"), "preserved_mainnet_4_records")
    status = require_string(preserved.get("status"), "preserved_mainnet_4_records.status").lower()
    for fragment in EXPECTED_MAINNET_4_STATUS_FRAGMENTS:
        require(fragment.lower() in status, f"preserved Mainnet .4 status must record {fragment!r}")
    hashes = require_object(preserved.get("sha256"), "preserved_mainnet_4_records.sha256")
    require(set(hashes) == set(EXPECTED_PRESERVED_MAINNET_4_PATHS), "preserved Mainnet .4 path set changed; use the exact reviewed allowlist")
    for relative, expected in hashes.items():
        require(sha256_file(root, relative) == expected, f"preserved Mainnet .4 record changed: {relative}")


def validate_preserved_mainnet_5(root: Path, inventory: dict) -> None:
    preserved = require_object(inventory.get("preserved_mainnet_5_records"), "preserved_mainnet_5_records")
    status = require_string(preserved.get("status"), "preserved_mainnet_5_records.status").lower()
    for fragment in EXPECTED_MAINNET_5_STATUS_FRAGMENTS:
        require(fragment.lower() in status, f"preserved Mainnet .5 status must record {fragment!r}")
    hashes = require_object(preserved.get("sha256"), "preserved_mainnet_5_records.sha256")
    require(set(hashes) == set(EXPECTED_PRESERVED_MAINNET_5_PATHS), "preserved Mainnet .5 path set changed; use the exact reviewed allowlist")
    for relative, expected in hashes.items():
        require(sha256_file(root, relative) == expected, f"preserved Mainnet .5 record changed: {relative}")


def validate_preserved_testnet(root: Path, inventory: dict) -> None:
    preserved = require_object(inventory.get("preserved_testnet_records"), "preserved_testnet_records")
    hashes = require_object(preserved.get("sha256"), "preserved_testnet_records.sha256")
    require(set(hashes) == set(EXPECTED_PRESERVED_TESTNET_PATHS), "preserved Testnet path set changed; use the exact reviewed allowlist")
    for relative, expected in hashes.items():
        require(require_string(relative, "preserved path").startswith(("support/release/", "tests/fixtures/")), "preserved path escaped the record directories")
        require(sha256_file(root, relative) == expected, f"preserved Testnet record changed: {relative}")


def parse_cargo_version(text: str) -> str:
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', text)
    require(match is not None, "Cargo.toml package version not found")
    return match.group(1)  # type: ignore[union-attr]


def load_mainnet_gate(root: Path, *, require_release_version: bool = True) -> dict:
    base = root.resolve()
    require(base.is_dir(), "source root is not a directory")
    try:
        inventory = json.loads(read_text(base, INVENTORY_REL))
    except json.JSONDecodeError as error:
        raise MainnetGateError("Mainnet distribution inventory is malformed") from error
    require(isinstance(inventory, dict), "Mainnet distribution inventory must be an object")
    require(inventory.get("schema") == INVENTORY_SCHEMA, f"unexpected Mainnet inventory schema: {inventory.get('schema')!r}")
    scope = require_string(inventory.get("scope"), "scope")
    require("v0.1.0-mainnet.6" in scope and "chain 1776" in scope, "Mainnet inventory scope must name the release and chain 1776")
    verification = require_object(inventory.get("verification"), "verification")
    require(verification.get("lightweight_tag_required") is True, "release verification must require a lightweight tag at the exact commit")
    require(verification.get("github_verified_commit_required") is True, "release verification must require a GitHub-verified source commit")
    # Legacy signed/annotated-tag fields must be absent or exactly False:
    # truthy-typed stand-ins such as 1 or "true" are malformed inventory,
    # not a False setting, and fail closed here.
    for legacy_field in ("signed_tag_required", "annotated_tag_peeled_commit_required", "github_verified_tag_required"):
        legacy_value = verification.get(legacy_field)
        require(legacy_value is None or legacy_value is False, f"release verification field {legacy_field} must be absent or false for v0.1.0-mainnet.6")
    release = require_object(inventory.get("release"), "release")
    require(
        release
        == {
            "version": EXPECTED_RELEASE_VERSION,
            "tag": EXPECTED_RELEASE_TAG,
            "tag_policy": EXPECTED_TAG_POLICY,
            "channel": "mainnet",
            "exact_tag_required": True,
        },
        "Mainnet release identity changed",
    )
    intent = require_object(inventory.get("release_intent"), "release_intent")
    require(intent.get("draft_only") is True, "Mainnet release intent must be draft-only")
    require(intent.get("publication_authorized") is False, "publication must not be authorized")
    require(intent.get("final_release_controls_complete") is False, "final release controls must remain outstanding")
    require(intent.get("testnet_policy_inherited") is False, "Testnet policy must not be inherited")
    review_model = require_string(intent.get("review_model"), "release_intent.review_model")
    # The self-approval term status lives in security_records and must agree
    # with the release-intent review model and authorization date. RECORDED
    # requires an explicit confirmation date; OUTSTANDING requires the
    # absence of one and keeps every authorization output false.
    sod_records = require_object(
        require_object(inventory.get("security_records"), "security_records").get("separation_of_duties"),
        "security_records.separation_of_duties",
    )
    term_recorded = sod_records.get("term_status") == "RECORDED"
    if term_recorded:
        require("TERM RECORDED" in review_model, "release intent must record the self-approval term as recorded")
        require("OUTSTANDING" not in review_model.upper(), "release intent must not leave the self-approval term outstanding")
        require_string(intent.get("authorized_on"), "release_intent.authorized_on")
    else:
        require("OUTSTANDING" in review_model.upper(), "release intent must mark the self-approval term outstanding until owner confirmation")
        require("TERM RECORDED" not in review_model, "release intent must not claim a recorded term while confirmation is outstanding")
        require(intent.get("authorized_on") is None, "release intent must not carry an authorization date while confirmation is outstanding")
    require(isinstance(intent.get("not_authorized"), list) and len(intent["not_authorized"]) >= 5, "Mainnet release intent must enumerate what is not authorized")

    deployment_inventory = require_object(inventory.get("deployment"), "deployment")
    require(deployment_inventory.get("chain_id") == EXPECTED_CHAIN_ID, "inventory chain id must be 1776")
    token = require_object(deployment_inventory.get("ast_token"), "deployment.ast_token")
    require(token.get("address") == EXPECTED_TOKEN, "inventory AST token changed")
    coordinator = require_object(deployment_inventory.get("genesis_coordinator"), "deployment.genesis_coordinator")
    require(coordinator.get("address") == EXPECTED_COORDINATOR, "inventory Coordinator changed")
    inventory_nodes = require_list(deployment_inventory.get("nodes"), "deployment.nodes")
    require(len(inventory_nodes) == 9, "inventory must list nine nodes")
    require([node.get("id") for node in inventory_nodes] == list(range(1, 10)), "inventory node ids must be 1..9")
    require([node.get("address") for node in inventory_nodes] == EXPECTED_NODES, "inventory node addresses or audited order changed")
    require(token.get("name") == "Astatine" and token.get("symbol") == "AST" and token.get("decimals") == 9, "inventory token metadata changed")
    require(token.get("owner") == EXPECTED_ZERO_OWNER, "inventory AST token owner must be the renounced zero address")
    require(token.get("original_owner") == EXPECTED_ORIGINAL_TOKEN_OWNER, "inventory AST token original owner record changed")
    require(token.get("runtime_code_hash") == EXPECTED_TOKEN_RUNTIME, "inventory AST token runtime hash changed")
    require(token.get("bank_denom") == EXPECTED_TOKEN_BANK_DENOM, "inventory AST token bank denom changed")
    require(token.get("token_factory_admin") == EXPECTED_TOKEN_FACTORY_ADMIN, "inventory AST token factory admin changed")
    require(coordinator.get("expected_ast_token") == EXPECTED_TOKEN, "inventory Coordinator token pin changed")
    mining = require_object(deployment_inventory.get("mining_parameters"), "deployment.mining_parameters")
    require(mining.get("initial_reward_base_units") == EXPECTED_INITIAL_REWARD, "inventory initial reward must be 1 AST")
    require(mining.get("submission_fee_wei") == EXPECTED_SUBMISSION_FEE, "inventory submission fee must be 0.003 INJ")
    controller = require_object(deployment_inventory.get("revenue_controller"), "deployment.revenue_controller")
    require(controller.get("address") == EXPECTED_CONTROLLER, "inventory controller address changed")
    require(controller.get("phase1_liquidity_target_wei") == EXPECTED_PHASE1_TARGET, "inventory controller target must be 350 INJ")
    require(controller.get("phase2_active") is False, "Phase 2 must be recorded as not active")

    deployment = parse_mainnet_deployment(read_text(base, DEPLOYMENT_REL))
    validate_deployment(inventory, deployment)
    validate_security_records(inventory, read_text(base, SECURITY_REL))
    validate_release_evidence(base, inventory)
    validate_distribution(inventory)
    validate_preserved_mainnet_1(base, inventory)
    validate_preserved_mainnet_2(base, inventory)
    validate_preserved_mainnet_3(base, inventory)
    validate_preserved_mainnet_4(base, inventory)
    validate_preserved_mainnet_5(base, inventory)
    validate_preserved_testnet(base, inventory)

    cargo_version = parse_cargo_version(read_text(base, CARGO_TOML_REL))
    if require_release_version:
        require(cargo_version == EXPECTED_RELEASE_VERSION, f"Cargo package version must be exactly {EXPECTED_RELEASE_VERSION!r}, got {cargo_version!r}")
    repository = read_text(base, "support/release-repository.txt").strip()
    require(repository == EXPECTED_REPOSITORY, f"release repository changed: {repository!r}")

    # The historical Testnet gate must still load; a Mainnet release may add
    # records but must not break or rewrite the preserved Testnet record set.
    import importlib.util

    gate_path = base / "support/release/gate.py"
    spec = importlib.util.spec_from_file_location("astatine_release_gate", gate_path)
    require(spec is not None and spec.loader is not None, "cannot load the preserved Testnet gate")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    module.load_gate(base)  # type: ignore[attr-defined]

    return {
        "state": "release-intent-authorized" if term_recorded else "release-preparation-outstanding-authorization",
        "mainnet": True,
        "release": release,
        "release_intent_authorized": term_recorded,
        "source_status": "RELEASE-INTENT-AUTHORIZED" if term_recorded else "RELEASE-PREPARATION-OUTSTANDING-AUTHORIZATION",
        "binary_status": "RELEASE-INTENT-AUTHORIZED" if term_recorded else "RELEASE-PREPARATION-OUTSTANDING-AUTHORIZATION",
        "release_controls": {
            "status": "MAINNET DRAFT-ONLY",
            "tag_policy": EXPECTED_TAG_POLICY,
            "exact_tag_required": True,
        },
        "owner_self_approval": {
            "status": "ACTIVE \u2014 MAINNET OWNER SELF-APPROVAL" if term_recorded else "OUTSTANDING \u2014 MAINNET OWNER SELF-APPROVAL CONFIRMATION REQUIRED",
            "approved_by": "project owner",
            "approved_on": intent.get("authorized_on") if term_recorded else None,
            "model": "OWNER SELF-APPROVAL",
            "mainnet_specific": True,
            "inherited_from_testnet_9": False,
            "time_bound": EXPECTED_SOD_TERM,
            "scope": EXPECTED_SOD_SCOPE,
            "independent_reviewer": False,
            "separation_of_duties": "NONE \u2014 the same owner account approves and publishes; no independent second approver.",
            "security_tradeoff": "A compromised, malicious, or mistaken owner account can approve and publish without another human check.",
            "residual_risk_accepted": term_recorded,
            "owner_attested": term_recorded,
            "independent_verification": False,
        },
        "rights_decision": (
            "OWNER-AUTHORIZED RELEASE INTENT \u2014 MAINNET DRAFT-ONLY; FINAL RELEASE "
            "CONTROLS OUTSTANDING; publication is not authorized; no independent "
            "review and no separate approver is claimed."
            if term_recorded
            else "OWNER CONFIRMATION OUTSTANDING \u2014 MAINNET DRAFT-ONLY PREPARATION ONLY; "
            "FINAL RELEASE CONTROLS OUTSTANDING; publication, tag creation, and "
            "release packaging are not authorized; no independent "
            "review and no separate approver is claimed."
        ),
        "notice_applicability": (
            "Third-party notices are generated from Cargo.lock with the pinned "
            "cargo-about; this is a technical record, not a legal conclusion."
        ),
        "release_intent_authorization": {
            "status": "MAINNET RELEASE PREPARATION - DRAFT-ONLY",
        },
        "technical_notice_review": {
            "reviewed_by": "repository technical review; not a separate approver",
        },
        "historical_release_intent": None,
        "draft_only": True,
        "publication_authorized": False,
        "final_release_controls_complete": False,
        "separation_of_duties_term": EXPECTED_SOD_TERM,
        "repository": repository,
        "package_name": EXPECTED_PACKAGE_NAME,
        "package_version": cargo_version,
        "inventory_path": INVENTORY_REL,
        "release_notes_path": NOTES_REL,
        "source_provenance_path": PROVENANCE_REL,
        "security_decisions_path": SECURITY_REL,
        "install_guide_path": INSTALL_REL,
        "targets": EXPECTED_TARGETS,
        "archives": {key: value[0] for key, value in EXPECTED_ARCHIVES.items()},
        "archive_roots": {key: value[1] for key, value in EXPECTED_ARCHIVES.items()},
        "archive_binaries": {key: value[2] for key, value in EXPECTED_ARCHIVES.items()},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate the Mainnet release preparation records.")
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--json", action="store_true", help="print the normalized gate record as JSON")
    parser.add_argument("--skip-version", action="store_true", help="do not bind the Cargo package version")
    args = parser.parse_args(argv)
    try:
        gate = load_mainnet_gate(Path(args.root), require_release_version=not args.skip_version)
    except (MainnetGateError, OSError) as error:
        print(f"mainnet gate: FAIL: {error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(gate, indent=2, sort_keys=True))
    else:
        print("mainnet gate: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
