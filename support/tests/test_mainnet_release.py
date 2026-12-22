#!/usr/bin/env python3
"""Mainnet release-preparation regression tests (``v0.1.0-mainnet.6``).

Validates the additive Mainnet release records, the exact deployment identity,
the recorded owner acknowledgements, the separate time-bounded self-approval
decision, preservation of the Testnet records, and the Mainnet packager channel.
Never touches the network, wallets, a real tag, or a release.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
GATE_PATH = ROOT / "support" / "release" / "mainnet_gate.py"
BUILDER_PATH = ROOT / "support" / "release" / "build-release.py"
INVENTORY = ROOT / "support" / "release" / "mainnet-distribution-inventory.json"
NOTES = ROOT / "support" / "release" / "RELEASE_NOTES-v0.1.0-mainnet.6.md"
SECURITY = ROOT / "docs" / "MAINNET_SECURITY_DECISIONS.md"
INSTALL = ROOT / "docs" / "MAINNET_INSTALL_AND_UPGRADE.md"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"

EXPECTED_TAG = "v0.1.0-mainnet.6"
EXPECTED_VERSION = "0.1.0-mainnet.6"
ACK_REVENUE = (
    "Mainnet revenueRecipient is the deployed AstatineRevenueController "
    "0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C, not the Testnet fee recipient."
)
ACK_BUYBACK = (
    "Buyback disposal transfers AST to a dead address and does not reduce ERC-20 "
    "totalSupply; it is not a burn."
)
TIME_BOUND = "expires at first publication of v0.1.0-mainnet.6, whichever comes first"
SCOPE = (
    "v0.1.0-mainnet.6 only; owner self-approval with no independent second approver; "
    "does NOT authorize Genesis activation, RevenueController Phase 2, or real-INJ "
    "spending beyond the miner operator's own approved cap; not inherited from or "
    "extending the Testnet.9, Mainnet.1, Mainnet.2, Mainnet.3, Mainnet.4, or Mainnet.5 self-approvals; publication itself remains a separate "
    "manual owner action."
)

FAKE_ELF = (
    b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    + (2).to_bytes(2, "little") + (62).to_bytes(2, "little")
    + (1).to_bytes(4, "little") + bytes(40)
)
FAKE_MACHO = (
    b"\xcf\xfa\xed\xfe"
    + (0x0100000C).to_bytes(4, "little")
    + (0).to_bytes(4, "little")
    + (2).to_bytes(4, "little")
    + bytes(20)
)
FAKE_PE = (
    b"MZ" + bytes(58) + (64).to_bytes(4, "little")
    + b"PE\x00\x00" + (0x8664).to_bytes(2, "little") + bytes(20) + bytes(64)
)


def load_module(path: pathlib.Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GATE = load_module(GATE_PATH, "astatine_mainnet_release_gate")
BUILDER = load_module(BUILDER_PATH, "astatine_mainnet_release_builder")


def inventory() -> dict:
    return json.loads(INVENTORY.read_text(encoding="utf-8"))


class MainnetReleaseRecordTests(unittest.TestCase):
    def test_gate_passes_on_the_candidate(self) -> None:
        gate = GATE.load_mainnet_gate(ROOT)
        self.assertEqual(gate["state"], "release-intent-authorized")
        self.assertTrue(gate["release_intent_authorized"])
        self.assertEqual(gate["owner_self_approval"]["status"], "ACTIVE \u2014 MAINNET OWNER SELF-APPROVAL")
        self.assertEqual(gate["owner_self_approval"]["approved_on"], "2026-12-23")
        self.assertTrue(gate["owner_self_approval"]["owner_attested"])
        self.assertFalse(gate["publication_authorized"])
        self.assertFalse(gate["final_release_controls_complete"])
        self.assertEqual(gate["release"]["version"], EXPECTED_VERSION)
        self.assertEqual(gate["release"]["tag"], EXPECTED_TAG)
        self.assertEqual(gate["release"]["channel"], "mainnet")

    def test_cargo_version_is_the_mainnet_candidate(self) -> None:
        text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{EXPECTED_VERSION}"', text)
        lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
        self.assertRegex(lock, r'name = "astatine-cli-rust"\nversion = "0\.1\.0-mainnet\.6"')

    def test_deployment_identity_is_exact(self) -> None:
        data = inventory()["deployment"]
        self.assertEqual(data["chain_id"], 1776)
        self.assertEqual(data["ast_token"]["address"].lower(), "0x3edb0925ea916cb5b97001b68a5e800efef2006e")
        self.assertEqual(data["ast_token"]["decimals"], 9)
        self.assertEqual(data["genesis_coordinator"]["address"].lower(), "0x38eb92f63e0de9495c8c9b17f8f8e46525647e7b")
        self.assertEqual(len(data["nodes"]), 9)
        self.assertEqual(
            [node["id"] for node in data["nodes"]],
            list(range(1, 10)),
        )
        self.assertEqual(
            [node["address"] for node in data["nodes"]],
            [
                "0xf92D6980087347032ED6a86AD557EC83bF76891d",
                "0xBAFeb47635ff1A9B92Fc3121CC993ae0ecb399f7",
                "0x9ef27bc7048D9b59B00057fdF8cDbD792Fa43e44",
                "0x7C827530eDE8fa5d0C38501ce1bAbE2B48Cfbd69",
                "0x596B7d46ea015fb70Dd1bc0125F2eb0A03cE9CF4",
                "0x3ef5b4a5588c9A955e8d8B32CbaD52668dcfD3DA",
                "0x0876fE93935efF7F37bF425DC326da8c06e065dA",
                "0x64A8b8a513635a7F09AF797B76c25AA099c8F5ee",
                "0xb48bc5f57B352f008baE6044B1A9116C10647536",
            ],
        )
        self.assertEqual(data["ast_token"]["name"], "Astatine")
        self.assertEqual(data["ast_token"]["symbol"], "AST")
        self.assertEqual(data["ast_token"]["owner"], "0x0000000000000000000000000000000000000000")
        self.assertEqual(data["ast_token"]["original_owner"], "0x2B8b9f9559a9963315A83A4400Da868274Be26C0")
        self.assertEqual(data["ast_token"]["runtime_code_hash"], "0x374e8e354b84990e6fb359b78f1b32e4c56c857facd619ceb223d5ed270b4d1d")
        self.assertEqual(data["mining_parameters"]["initial_reward_base_units"], "1000000000")
        self.assertEqual(data["mining_parameters"]["submission_fee_wei"], "3000000000000000")
        self.assertEqual(data["mining_parameters"]["retarget_interval"], 120)
        controller = data["revenue_controller"]
        self.assertEqual(controller["phase1_liquidity_target_wei"], "350000000000000000000")
        self.assertFalse(controller["phase2_active"])

    def test_owner_acknowledgements_are_exact(self) -> None:
        records = inventory()["security_records"]
        self.assertEqual(records["owner_acknowledgements"]["revenue_recipient"], ACK_REVENUE)
        self.assertEqual(records["owner_acknowledgements"]["buyback_disposal"], ACK_BUYBACK)
        text = SECURITY.read_text(encoding="utf-8")
        self.assertIn(ACK_REVENUE, text)
        self.assertIn(ACK_BUYBACK, text)

    def test_mainnet_self_approval_is_separate_and_time_bounded(self) -> None:
        sod = inventory()["security_records"]["separation_of_duties"]
        self.assertEqual(sod["model"], "OWNER SELF-APPROVAL")
        self.assertTrue(sod["mainnet_specific"])
        self.assertFalse(sod["inherited_from_testnet_9"])
        self.assertTrue(sod["time_bounded"])
        self.assertEqual(sod["term_status"], "RECORDED")
        self.assertEqual(sod["term_date_or_event"], TIME_BOUND)
        self.assertEqual(sod["scope"], SCOPE)
        text = SECURITY.read_text(encoding="utf-8")
        self.assertIn(TIME_BOUND, text)
        self.assertIn(SCOPE, text)

    def test_mainnet_self_approval_is_not_inherited_from_dot_one(self) -> None:
        sod = inventory()["security_records"]["separation_of_duties"]
        self.assertFalse(sod["inherited_from_mainnet_1"])
        self.assertFalse(sod["inherited_from_mainnet_2"])
        self.assertFalse(sod["inherited_from_mainnet_3"])
        self.assertFalse(sod["inherited_from_mainnet_4"])
        self.assertFalse(sod["inherited_from_mainnet_5"])
        self.assertFalse(sod["independent_human_approver"])
        self.assertIn("preserved intact", SECURITY.read_text(encoding="utf-8"))

    def test_advisory_acceptance_is_revalidated_and_not_inherited(self) -> None:
        advisory = inventory()["security_records"]["advisory_acceptance"]
        self.assertEqual(advisory["advisory"], "RUSTSEC-2026-0387")
        self.assertEqual(advisory["expires_on"], "2027-01-10")
        self.assertEqual(advisory["revalidated_on"], "2026-12-23")
        self.assertFalse(advisory["mainnet_1_acceptance_inherited"])
        self.assertFalse(advisory["mainnet_2_acceptance_inherited"])
        self.assertFalse(advisory["mainnet_3_acceptance_inherited"])
        self.assertFalse(advisory["mainnet_4_acceptance_inherited"])
        self.assertFalse(advisory["mainnet_5_acceptance_inherited"])
        self.assertFalse(advisory["testnet_acceptance_inherited"])
        self.assertEqual(advisory["expires_on_publication"], EXPECTED_TAG)
        self.assertTrue(advisory["expires_on_lockfile_or_graph_change"])
        self.assertTrue(advisory["guarded_audit_exception_retained"])
        self.assertTrue(advisory["crypto_bigint_0_5_5_outside_active_graph"])
        self.assertFalse(advisory["advisory_clean_claimed"])
        text = SECURITY.read_text(encoding="utf-8")
        self.assertIn("revalidated on `2026-12-23`", " ".join(text.split()))
        self.assertIn("2027-01-10", text)

    def test_preserved_mainnet_dot_one_records_are_byte_for_byte(self) -> None:
        preserved = inventory()["preserved_mainnet_1_records"]
        self.assertEqual(
            set(preserved["sha256"]),
            {
                "support/release/RELEASE_NOTES-v0.1.0-mainnet.1.md",
                "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.1.md",
            },
        )
        for relative, expected in preserved["sha256"].items():
            actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, relative)
        status = preserved["status"].lower()
        for fragment in ("tagged-but-undrafted", "8bb12f3f02a3c3753f9ffd4a48b5342817f858c1", "not moved, deleted, or supplemented"):
            self.assertIn(fragment, status)

    def test_authorization_recorded_state_is_exact(self) -> None:
        # The .4 self-approval term is recorded: the verbatim texts are
        # present, the authorization date is set, and no placeholder or
        # outstanding-term markers remain.
        security = SECURITY.read_text(encoding="utf-8")
        self.assertNotIn("OUTSTANDING", security)
        self.assertNotIn("OWNER INPUT REQUIRED", security)
        inventory_text = INVENTORY.read_text(encoding="utf-8")
        self.assertIn("TERM RECORDED", inventory_text)
        self.assertNotIn("TERM OUTSTANDING", inventory_text)
        self.assertNotIn("OWNER INPUT REQUIRED", inventory_text)
        self.assertEqual(inventory()["release_intent"]["authorized_on"], "2026-12-23")
        for text in (security, inventory_text):
            self.assertNotIn("TBD", text)
            self.assertNotIn("TODO", text)

    def test_acknowledgements_are_not_described_as_outstanding(self) -> None:
        audit = (ROOT / "docs" / "MAINNET_DEPLOYMENT_AUDIT.md").read_text(encoding="utf-8")
        for stale in (
            "flagged above for owner acknowledgement",
            "unresolved owner acknowledgement",
            "no acknowledgement is asserted",
            "unresolved deployment discrepancy",
        ):
            self.assertNotIn(stale, audit)
        self.assertIn("acknowledged and recorded", audit)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("now also carries the approved per-run", readme)
        recovery = (ROOT / "docs" / "MAINNET_JOURNAL_AND_RECOVERY.md").read_text(encoding="utf-8")
        self.assertNotIn("prior authenticated per-run schema", recovery)

    def test_release_notes_cover_required_disclosures(self) -> None:
        notes = NOTES.read_text(encoding="utf-8")
        for fragment in (
            "Selecting Mainnet is explicit",
            "does not silently move to Mainnet",
            "AUTHORIZE REAL INJ",
            "v9 is upgraded in place to v10",
            "schema-8-and-earlier journal",
            "Downgrade compatibility is not guaranteed",
            "Automatic AST reward forwarding remains disabled.",
            "350",
            "0.003",
            "1776",
            "Genesis is inactive",
            "does not activate Genesis",
            "not Developer ID signed",
            "not notarized",
            "source-build fallback",
            "set -euo pipefail",
            "gh release verify",
            "astatine init --network mainnet",
            "System Settings → Privacy & Security → Open",
            "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.6.md",
            "docs/MAINNET_MACOS_ARM64_INSTALL.md",
            "docs/MAINNET_LINUX_X86_64_INSTALL.md",
            "docs/MAINNET_WINDOWS_X86_64_INSTALL.md",
            "500,000",
            "Synchronizing network...",
            "Finalization pending...",
        ):
            self.assertIn(fragment, notes)
        self.assertIn("0x3Edb0925Ea916CB5B97001b68a5e800efef2006e", notes)
        self.assertIn("zero owner", notes)
        self.assertIn("intentionally renounced", notes)
        self.assertIn("0x0000000000000000000000000000000000000000", notes)
        self.assertIn(TIME_BOUND, notes)
        self.assertIn("not inherited", notes)
        # The release body must never point at a Testnet tag or Testnet asset.
        self.assertNotIn("v0.1.0-testnet", notes)
        self.assertNotIn("astatine-v0.1.0-testnet", notes)

    def test_install_guide_covers_migration_and_backup(self) -> None:
        text = INSTALL.read_text(encoding="utf-8")
        for fragment in (
            "Back up existing state",
            "v9 to v10",
            "Downgrade compatibility is not guaranteed.",
            "schema-8-and-earlier journal",
            "AUTHORIZE REAL INJ",
            "astatine recover",
            "authenticated but not encrypted",
        ):
            self.assertIn(fragment, text)

    def test_install_guide_is_self_contained_for_mainnet(self) -> None:
        text = INSTALL.read_text(encoding="utf-8")
        for fragment in (
            "v0.1.0-mainnet.6",
            "astatine-v0.1.0-mainnet.6-macos-arm64.tar.gz",
            "astatine-v0.1.0-mainnet.6-linux-x86_64.tar.gz",
            "astatine-v0.1.0-mainnet.6-windows-x86_64.zip",
            "SHA256SUMS",
            "gh attestation verify",
            "--signer-workflow",
            "--source-digest",
            "--source-ref",
            "refs/tags/v0.1.0-mainnet.6",
            "https://github.com/$repo/releases/download/$tag",
            "tar -xzf",
            "Expand-Archive",
            "$HOME/.local/bin",
            "set -euo pipefail",
            "gh release verify",
            "astatine init --network mainnet",
            "Do not use the Testnet.9 platform guides for Mainnet.",
            "not Developer ID signed",
            "not notarized",
            "source-build fallback",
        ):
            self.assertIn(fragment, text)
        self.assertNotIn("tag=v0.1.0-testnet.9", text)
        self.assertNotIn("asset=astatine-v0.1.0-testnet.9", text)

    def test_mainnet_platform_guides_are_channel_explicit(self) -> None:
        cases = (
            ("docs/MAINNET_MACOS_ARM64_INSTALL.md", "astatine-v0.1.0-mainnet.6-macos-arm64.tar.gz", "macOS"),
            ("docs/MAINNET_LINUX_X86_64_INSTALL.md", "astatine-v0.1.0-mainnet.6-linux-x86_64.tar.gz", "Linux"),
            ("docs/MAINNET_WINDOWS_X86_64_INSTALL.md", "astatine-v0.1.0-mainnet.6-windows-x86_64.zip", "Windows"),
        )
        for relative, asset, channel in cases:
            text = (ROOT / relative).read_text(encoding="utf-8")
            self.assertIn("Mainnet", text)
            self.assertIn("Injective EVM chain 1776", text)
            self.assertIn("v0.1.0-mainnet.6", text)
            self.assertIn(asset, text)
            self.assertIn("SHA256SUMS", text)
            self.assertIn("gh attestation verify", text)
            self.assertIn("gh release verify", text)
            self.assertIn("astatine init --network mainnet", text)
            self.assertIn("--signer-workflow", text)
            self.assertIn("--source-digest", text)
            self.assertIn("refs/tags/v0.1.0-mainnet.6", text)
            self.assertIn("Do not use", text)
            self.assertNotIn("v0.1.0-testnet.9", text)
            self.assertNotIn("astatine-v0.1.0-testnet.9", text)
            self.assertIn(channel, text)

    def test_macos_gatekeeper_disclosure_is_plain(self) -> None:
        notes = NOTES.read_text(encoding="utf-8")
        mac = (ROOT / "docs" / "MAINNET_MACOS_ARM64_INSTALL.md").read_text(encoding="utf-8")
        for text in (notes, mac):
            self.assertIn("ad-hoc", text)
            self.assertIn("not Developer ID", text)
            self.assertIn("not notarized", text)
            self.assertIn("System Settings", text)
            self.assertIn("Open Anyway", text)
            self.assertIn("source-build fallback", text)
        self.assertIn("do not disable gatekeeper", mac.lower())
        self.assertIn("quarantine", mac.lower())

    def test_preserved_mainnet_dot_two_records_are_byte_for_byte(self) -> None:
        preserved = inventory()["preserved_mainnet_2_records"]
        self.assertEqual(
            set(preserved["sha256"]),
            {
                "support/release/RELEASE_NOTES-v0.1.0-mainnet.2.md",
                "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.2.md",
            },
        )
        for relative, expected in preserved["sha256"].items():
            actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, relative)
        status = preserved["status"].lower()
        for fragment in (
            "ab2de599db49d4caaa275c724d91235ab84f04be",
            "479002708",
            "unpublished",
            "not moved, deleted, or supplemented",
        ):
            self.assertIn(fragment, status)

    def test_preserved_mainnet_dot_three_records_are_byte_for_byte(self) -> None:
        preserved = inventory()["preserved_mainnet_3_records"]
        self.assertEqual(
            set(preserved["sha256"]),
            {
                "support/release/RELEASE_NOTES-v0.1.0-mainnet.3.md",
                "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.3.md",
            },
        )
        for relative, expected in preserved["sha256"].items():
            actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, relative)
        status = preserved["status"].lower()
        for fragment in (
            "73e6f8d7cae5f974486218db6dbd257e30ed3a46",
            "b4132b8bbd68bce3d2a44d3c11196ea675b473c9",
            "479723903",
            "not moved, deleted, or supplemented",
        ):
            self.assertIn(fragment, status)

    def test_preserved_mainnet_dot_four_records_are_byte_for_byte(self) -> None:
        preserved = inventory()["preserved_mainnet_4_records"]
        self.assertEqual(
            set(preserved["sha256"]),
            {
                "support/release/RELEASE_NOTES-v0.1.0-mainnet.4.md",
                "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.4.md",
            },
        )
        for relative, expected in preserved["sha256"].items():
            actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, relative)
        status = preserved["status"].lower()
        for fragment in (
            "be31a37ad6642834ebea1c6272ba3bf5800cc7dc",
            "not moved, deleted, or supplemented",
        ):
            self.assertIn(fragment, status)

    def test_preserved_mainnet_dot_five_records_are_byte_for_byte(self) -> None:
        preserved = inventory()["preserved_mainnet_5_records"]
        self.assertEqual(
            set(preserved["sha256"]),
            {
                "support/release/RELEASE_NOTES-v0.1.0-mainnet.5.md",
                "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.5.md",
            },
        )
        for relative, expected in preserved["sha256"].items():
            actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, relative)
        status = preserved["status"].lower()
        for fragment in (
            "c341cf8c11bddaad89678fe782b8ddf4d9204bbd",
            "published",
            "immutable",
            "not moved, deleted, or supplemented",
        ):
            self.assertIn(fragment, status)

    def test_preserved_testnet_records_are_byte_for_byte(self) -> None:
        hashes = inventory()["preserved_testnet_records"]["sha256"]
        expected_paths = {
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
        }
        self.assertEqual(set(hashes), expected_paths)
        for relative, expected in hashes.items():
            actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, relative)

    def test_three_platform_archive_names(self) -> None:
        distribution = inventory()["distribution"]
        names = sorted(record["name"] for record in distribution["archives"].values())
        self.assertEqual(
            names,
            [
                f"astatine-{EXPECTED_TAG}-linux-x86_64.tar.gz",
                f"astatine-{EXPECTED_TAG}-macos-arm64.tar.gz",
                f"astatine-{EXPECTED_TAG}-windows-x86_64.zip",
            ],
        )
        self.assertEqual(distribution["checksums_asset"], "SHA256SUMS")
        self.assertEqual(distribution["provenance_asset"], "release-provenance.json")
        self.assertIn("--channel mainnet", distribution["packager"])

    def test_release_workflow_targets_the_exact_mainnet_tag(self) -> None:
        text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(f'EXPECTED_RELEASE_TAG: "{EXPECTED_TAG}"', text)
        self.assertIn(f'EXPECTED_RELEASE_VERSION: "{EXPECTED_VERSION}"', text)
        self.assertIn(f"support/release/RELEASE_NOTES-{EXPECTED_TAG}.md", text)
        self.assertIn("--channel mainnet", text)
        self.assertIn("-mainnet\\.", text)
        self.assertIn("--draft", text)
        self.assertNotIn("gh release edit", text)
        parsed = yaml.safe_load(text)
        triggers = parsed.get("on", parsed.get(True))
        self.assertIn("workflow_dispatch", triggers)

    def test_ci_guard_targets_the_mainnet_release_branch(self) -> None:
        text = CI_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("release/v0.1.0-mainnet.6", text)
        self.assertNotIn("release/v0.1.0-testnet.9", text)


class MainnetGateFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="astatine-mainnet-gate-")
        self.root = pathlib.Path(self.tmp.name) / "src"
        self.root.mkdir()
        # Copy only the inputs the Mainnet gate and packager read. Copying the
        # whole checkout would also copy generated workflow artifacts and make
        # the release cleanliness check depend on unrelated job state.
        for relative in (
            "Cargo.toml",
            "Cargo.lock",
            "LICENSE-MIT",
            "THIRD_PARTY_LICENSES.md",
            "rust-toolchain.toml",
            "support/release-repository.txt",
            "support/update-evm-test-fixtures.py",
            "support/update-genesis-coordinator-fixture.py",
            "deployments/mainnet.toml",
            "docs/MAINNET_SECURITY_DECISIONS.md",
            "docs/MAINNET_INSTALL_AND_UPGRADE.md",
        ):
            source = ROOT / relative
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        for relative in ("tests", "support/release"):
            source = ROOT / relative
            target = self.root / relative
            shutil.copytree(
                source,
                target,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _mutate(self, relative: str, old: str, new: str) -> None:
        path = self.root / relative
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def test_manifest_token_drift_fails_closed(self) -> None:
        self._mutate("deployments/mainnet.toml", "0x3Edb0925Ea916CB5B97001b68a5e800efef2006e", "0x0000000000000000000000000000000000000001")
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_manifest_nonzero_owner_fails_closed(self) -> None:
        self._mutate(
            "deployments/mainnet.toml",
            'owner = "0x0000000000000000000000000000000000000000"',
            'owner = "0x2B8b9f9559a9963315A83A4400Da868274Be26C0"',
        )
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_manifest_owner_drift_fails_closed(self) -> None:
        self._mutate(
            "deployments/mainnet.toml",
            'owner = "0x0000000000000000000000000000000000000000"',
            'owner = "0x0000000000000000000000000000000000000001"',
        )
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_manifest_node_order_drift_fails_closed(self) -> None:
        path = self.root / "deployments/mainnet.toml"
        text = path.read_text(encoding="utf-8")
        first = "0xf92D6980087347032ED6a86AD557EC83bF76891d"
        second = "0xBAFeb47635ff1A9B92Fc3121CC993ae0ecb399f7"
        swapped = text.replace(first, "__TMP__").replace(second, first).replace("__TMP__", second)
        path.write_text(swapped, encoding="utf-8")
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_legacy_signed_tag_field_malformed_fails_closed(self) -> None:
        # Absent or exactly False passes; truthy stand-ins such as 1 or
        # "true" are malformed inventory metadata and must fail closed.
        path = self.root / "support/release/mainnet-distribution-inventory.json"
        original = path.read_text(encoding="utf-8")
        for stand_in in ('"true"', "1"):
            mutated = original.replace(
                '"lightweight_tag_required":true',
                '"signed_tag_required":%s,"lightweight_tag_required":true' % stand_in,
                1,
            )
            self.assertNotEqual(mutated, original)
            path.write_text(mutated, encoding="utf-8")
            with self.assertRaises(GATE.MainnetGateError):
                GATE.load_mainnet_gate(self.root)
        path.write_text(original, encoding="utf-8")

    def test_release_notes_tamper_fails_closed(self) -> None:
        self._mutate(
            "support/release/RELEASE_NOTES-v0.1.0-mainnet.6.md",
            "Automatic AST reward forwarding remains disabled.",
            "Automatic AST reward forwarding is enabled.",
        )
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_missing_acknowledgement_fails_closed(self) -> None:
        self._mutate("docs/MAINNET_SECURITY_DECISIONS.md", ACK_BUYBACK, "Buyback is a burn.")
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_testnet_record_tamper_fails_closed(self) -> None:
        path = self.root / "support/release/RELEASE_NOTES-v0.1.0-testnet.8.md"
        path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_mainnet_dot_one_record_tamper_fails_closed(self) -> None:
        path = self.root / "support/release/RELEASE_NOTES-v0.1.0-mainnet.1.md"
        path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_mainnet_dot_two_record_tamper_fails_closed(self) -> None:
        path = self.root / "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.2.md"
        path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_mainnet_dot_three_record_tamper_fails_closed(self) -> None:
        path = self.root / "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.3.md"
        path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_mainnet_dot_five_record_tamper_fails_closed(self) -> None:
        path = self.root / "support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.5.md"
        path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_advisory_revalidation_field_is_required(self) -> None:
        path = self.root / "support/release/mainnet-distribution-inventory.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        del data["security_records"]["advisory_acceptance"]["revalidated_on"]
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_advisory_inheritance_fails_closed(self) -> None:
        path = self.root / "support/release/mainnet-distribution-inventory.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["security_records"]["advisory_acceptance"]["mainnet_1_acceptance_inherited"] = True
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_advisory_dot_four_or_missing_guarded_exception_fails_closed(self) -> None:
        for field, value in (
            ("mainnet_4_acceptance_inherited", True),
            ("mainnet_5_acceptance_inherited", True),
            ("guarded_audit_exception_retained", False),
            ("crypto_bigint_0_5_5_outside_active_graph", False),
        ):
            path = self.root / "support/release/mainnet-distribution-inventory.json"
            original = path.read_text(encoding="utf-8")
            data = json.loads(original)
            data["security_records"]["advisory_acceptance"][field] = value
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(GATE.MainnetGateError):
                GATE.load_mainnet_gate(self.root)
            path.write_text(original, encoding="utf-8")

    def test_self_approval_dot_four_inheritance_fails_closed(self) -> None:
        for field in ("inherited_from_mainnet_4", "inherited_from_mainnet_5"):
            path = self.root / "support/release/mainnet-distribution-inventory.json"
            original = path.read_text(encoding="utf-8")
            data = json.loads(original)
            data["security_records"]["separation_of_duties"][field] = True
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(GATE.MainnetGateError):
                GATE.load_mainnet_gate(self.root)
            path.write_text(original, encoding="utf-8")

    def test_recorded_inventory_with_pending_document_fails_closed(self) -> None:
        self._mutate(
            "docs/MAINNET_SECURITY_DECISIONS.md",
            "Time bound (recorded verbatim)",
            "Time bound (prepared verbatim",
        )
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_authorization_date_mismatch_fails_closed(self) -> None:
        path = self.root / "support/release/mainnet-distribution-inventory.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["release_intent"]["authorized_on"] = "2020-01-01"
        path.write_text(json.dumps(data, separators=(",", ":")) + "\n", encoding="utf-8")
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_wrong_release_identity_fails_closed(self) -> None:
        self._mutate(
            "support/release/mainnet-distribution-inventory.json",
            '"version":"0.1.0-mainnet.6"',
            '"version":"0.1.0-testnet.9"',
        )
        with self.assertRaises(GATE.MainnetGateError):
            GATE.load_mainnet_gate(self.root)

    def test_mainnet_builder_channel_packages_three_archives(self) -> None:
        binaries = pathlib.Path(self.tmp.name) / "bin"
        binaries.mkdir()
        macos = binaries / "macos"
        linux = binaries / "linux"
        windows = binaries / "windows.exe"
        macos.write_bytes(FAKE_MACHO + b"\x00" * 64)
        linux.write_bytes(FAKE_ELF)
        windows.write_bytes(FAKE_PE)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.email", "t@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.name", "t"], check=True)
        # The gate import can create bytecode caches in the synthetic tree; keep
        # the release cleanliness check meaningful while ignoring build caches.
        (self.root / ".gitignore").write_text("target/\n__pycache__/\n*.py[cod]\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(self.root), "commit", "-q", "-m", "candidate"], check=True)
        subprocess.run(["git", "-C", str(self.root), "tag", EXPECTED_TAG], check=True)
        out_tmp = tempfile.TemporaryDirectory(prefix="astatine-mainnet-out-")
        self.addCleanup(out_tmp.cleanup)
        out = pathlib.Path(out_tmp.name) / "out"
        result = BUILDER.run(
            source_root=self.root,
            output_dir=out,
            tag=EXPECTED_TAG,
            repository_id="123456789",
            macos_binary=macos,
            linux_binary=linux,
            windows_binary=windows,
            rustc_version="rustc 1.94.1 (e408947bf 2026-03-25)",
            cargo_version="cargo 1.94.1 (29ea6fb6a 2026-03-24)",
            channel="mainnet",
        )
        self.assertEqual(
            sorted(entry["filename"] for entry in result["archives"]),
            [
                f"astatine-{EXPECTED_TAG}-linux-x86_64.tar.gz",
                f"astatine-{EXPECTED_TAG}-macos-arm64.tar.gz",
                f"astatine-{EXPECTED_TAG}-windows-x86_64.zip",
            ],
        )
        prov = json.loads((out / "release-provenance.json").read_text(encoding="utf-8"))
        self.assertTrue(prov["mainnet"])
        owner = prov["owner_self_approval"]
        self.assertEqual(owner["model"], "OWNER SELF-APPROVAL")
        self.assertFalse(owner["independent_reviewer"])
        self.assertTrue(owner["owner_attested"])
        self.assertFalse(owner["independent_verification"])
        self.assertTrue(str(owner["separation_of_duties"]).startswith("NONE"))
        self.assertTrue(owner["residual_risk_accepted"])
        self.assertIn("compromised", owner["security_tradeoff"].lower())
        self.assertIn("expires at first publication", owner["time_bound"])
        self.assertIsNone(prov["historical_release_intent"])
        self.assertTrue(prov["mainnet"])
        self.assertEqual(prov["release"]["tag_policy"], f"refs/tags/{EXPECTED_TAG}")
        decision = prov["rights_decision"].lower()
        self.assertIn("owner-authorized release intent", decision)
        self.assertIn("final release controls outstanding", decision)
        self.assertNotIn("publication authorized", decision)
        self.assertNotIn("release approver", decision)
        self.assertIn(EXPECTED_TAG, (out / "SHA256SUMS").read_text(encoding="utf-8"))

        # The archive must carry Mainnet install notes, not Testnet guidance.
        import tarfile
        import zipfile

        expected_members = {
            "macos": f"astatine-{EXPECTED_TAG}-macos-arm64",
            "linux": f"astatine-{EXPECTED_TAG}-linux-x86_64",
            "windows": f"astatine-{EXPECTED_TAG}-windows-x86_64",
        }
        for key, archive in (
            ("macos", out / f"astatine-{EXPECTED_TAG}-macos-arm64.tar.gz"),
            ("linux", out / f"astatine-{EXPECTED_TAG}-linux-x86_64.tar.gz"),
        ):
            with tarfile.open(archive, "r:gz") as handle:
                install = handle.extractfile(f"{expected_members[key]}/INSTALL.md").read().decode("utf-8")
            self.assertIn("Injective EVM Mainnet (chain 1776)", install)
            self.assertIn(f"astatine-{EXPECTED_TAG}-{ 'macos-arm64' if key == 'macos' else 'linux-x86_64'}.tar.gz", install)
            self.assertNotIn("Testnet only", install)
            self.assertNotIn("v0.1.0-testnet.9", install)
        windows_archive = out / f"astatine-{EXPECTED_TAG}-windows-x86_64.zip"
        with zipfile.ZipFile(windows_archive) as handle:
            install = handle.read(f"{expected_members['windows']}/INSTALL.md").decode("utf-8")
        self.assertIn("Injective EVM Mainnet (chain 1776)", install)
        self.assertIn(f"astatine-{EXPECTED_TAG}-windows-x86_64.zip", install)
        self.assertNotIn("Testnet only", install)
        self.assertNotIn("v0.1.0-testnet.9", install)

    def test_mainnet_builder_rejects_an_unknown_channel(self) -> None:
        with self.assertRaises(BUILDER.ReleaseError):
            BUILDER.channel_profile("unknown")
        mainnet = BUILDER.channel_profile("mainnet")
        testnet = BUILDER.channel_profile("testnet")
        self.assertNotEqual(mainnet["tag"], testnet["tag"])
        self.assertEqual(mainnet["tag"], EXPECTED_TAG)


if __name__ == "__main__":
    unittest.main()
