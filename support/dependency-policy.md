# Dependency advisory policy

## RUSTSEC-2026-0387 guarded exception (not a clean fix)

Recorded advisory facts: `RUSTSEC-2026-0387` is a secret-dependent-timing
advisory affecting `crypto-bigint` releases before the patched `>=0.7.6`
release line. `Cargo.lock` retains the optional `crypto-bigint 0.5.5` entry
as an optional transitive dependency of `alloy-primitives 1.7.3` through
`k256 0.13.4` and `elliptic-curve 0.13.8`. There is no patched 0.5.x release
to select within the locked `k256 0.13` dependency line, and
`alloy-primitives 1.7.3` is the current pinned dependency line. No safe
lockfile-only removal has been demonstrated. A targeted attempt to update
the optional lock entry to `0.5.6` found no such package version. Manually
removing an optional transitive package from `Cargo.lock` is not compatible
with the repository's `--locked` build policy, and forcing such an edit is
explicitly out of scope. The optional dependency is therefore retained until
its upstream dependency line can be safely removed or upgraded.

The direct `alloy-primitives` dependency enables its `std` feature, so the
optional `k256` 0.13.x feature of `alloy-primitives 1.7.3` — the path that would
pull `crypto-bigint 0.5.5` through `k256 0.13.4` and `elliptic-curve 0.13.8`
— is inactive and outside the resolved build graph. The `k256` that is
selected in that graph is `k256 0.14.0`, reached through `bip32 0.6.0` and
`elliptic-curve 0.14.3`; the active target graph therefore uses
`crypto-bigint 0.7.9`, which is on the patched `>=0.7.6` release line.

For the historical `.7` candidate, the release workflow runs
`cargo build --locked --release` on native macOS ARM64, Linux x86_64, and
Windows x86_64 without additional Cargo feature flags. Target-specific dependency
trees and a nightly Cargo compile-unit plan for those three targets did not select
`crypto-bigint 0.5.5`. The unit plan is not compiler output. The candidate
release workflow has not run, and no `.7` release binary was available for
inspection. Authenticated native-check CI logs for commit `ff890e5` showed
compilation of `crypto-bigint 0.7.9` and no line for `0.5.5` on those three
targets; those CI runs are not the release workflow, and log absence does not
prove binary-level absence or exclude all risk. The associated commands and
results are recorded in `SECURITY_CRYPTO_REACHABILITY.md` in the local
`../evidence-v0.1.0-testnet.7/` directory relative to the repository root,
outside this repository.

An isolated feature-resolution experiment removed the old lock entries by
disabling the two direct Alloy `std` features and enabling `ruint/std`
directly. It also removed other lock entries and changed Windows dependency
edges. The changed feature configuration was not built or tested and is not
established as nonbreaking. Vendoring or modifying the upstream optional
dependency would introduce a separate source-provenance and policy change.
Neither approach is adopted here; a future fix requires review and target
validation rather than a manual lockfile deletion.

This is a guarded exception, not a clean fix. It does not state that the
advisory can never apply; it only records that the affected `0.5.5` package
is outside the active build graph, which is enforced by the checks below.
This exception must be revisited on upstream upgrade. The exact transition
is: while `crypto-bigint 0.5.5` (or any other affected `<0.7.6` entry) may
be present in `Cargo.lock`, the checker requires the
`cargo audit --ignore RUSTSEC-2026-0387` exception to stay; once `0.5.5` is
absent and every remaining locked `crypto-bigint` is on the patched
`>=0.7.6` line (or none remain) and the runtime positive active-graph check
proves no active build below that line, the audit exception must be removed
from `ci.yml`, and the checker fails if it is still present. Removing the
ignore flag is therefore a future `ci.yml` edit that must only happen when
the checker state flips, never pre-emptively while `0.5.5` is present.

An unignored `cargo audit` of the candidate lockfile fails on this advisory.
The existing CI exception is not advisory clearance. For
`v0.1.0-testnet.7` only, the owner explicitly accepted the documented residual
advisory risk on 2026-11-29 under the existing guarded exception, including
the unignored audit failure, the limits of graph, compile-plan, and binary
evidence, and the unproven feature-resolution workaround. This decision does
not add a suppression, establish that the advisory is inapplicable, constitute
a pull-request approval, authorize publication, or waive provenance, CI,
protection, or required human-approval checks.

CI keeps the existing `cargo audit --ignore RUSTSEC-2026-0387` exception
while the `0.5.5` entry is present, and enforces the guard via
`python3 support/check_dependency_policy.py --require-inactive`: with
`0.5.5` present it runs
`cargo tree --locked --all-features --target all -i crypto-bigint@0.5.5`
and fails if `crypto-bigint v0.5.5` appears; with `0.5.5` absent it runs the
positive check
`cargo tree --locked --all-features --target all --prefix none` and fails
if any active `crypto-bigint` is below the patched `>=0.7.6` line (no
active lines means the dependency is removed and passes). If a graph guard
ever finds an affected package in the active graph, the exception stays
and the build fails closed. `derivative 2.2.0` is also reported as
unmaintained by `cargo audit`, but is not a vulnerability advisory.

## RUSTSEC-2026-0486 disclosure and resolution for the `.9` candidate

Recorded advisory facts: `RUSTSEC-2026-0486` is an informational unsoundness
advisory for `rustix` releases `>=1.0.0, <1.1.6`. The affected `rustix::fs`
extended-attribute functions (`getxattr`, `lgetxattr`, `fgetxattr`, `listxattr`,
`llistxattr`, and `flistxattr`) can mark unwritten bytes as initialized when
given a zero-length buffer. The patched release line is `>=1.1.6`; the `0.38`
series is not affected because it does not expose the affected `Buffer` API.

The `.8` lockfile selected `rustix 1.1.5` on Unix through `crossterm 0.29.0`
and `tempfile 3.27.0`. That historical disclosure and the `.8` scoped
acceptance are preserved below and in the `.8` release record; they are not
extended to `.9`.

For the `.9` candidate the lockfile selects `rustix 1.1.6`, the patched
release. The change is lockfile-only: `cargo update -p rustix@1.1.5 --precise
1.1.6` provides the version and registry checksum, and the change set is eight
lines in `Cargo.lock` (the version, the checksum, and six disambiguated
references) plus two version strings in `THIRD_PARTY_LICENSES.md`. `Cargo.toml`,
`deny.toml`, `about.toml`, and the dependency feature set are unchanged; the
license expression and license files are identical between `1.1.5` and `1.1.6`,
so the notice text and summary count are unchanged apart from the two version
labels. `cargo metadata --locked` and `cargo tree --locked --target
x86_64-unknown-linux-gnu -i rustix@1.1.6` accept the edited lock, and
`rustix 1.1.5` is absent from `Cargo.lock` and from the active graph on every
target. `cargo audit -D unsound --ignore RUSTSEC-2026-0387` exits 0, which is
the direct evidence that the advisory is no longer reported. No suppression is
added for `RUSTSEC-2026-0486`, and no `.8` acceptance is reused.

## `.8` disclosure and scoped acceptance (historical)

The `.8` lockfile selected `rustix 1.1.5` on Unix through `crossterm 0.29.0`
and `tempfile 3.27.0`. The advisory was disclosed in the `.8` release notes. No
suppression was added for `RUSTSEC-2026-0486`, no dependency upgrade was
included in that metadata candidate, and no claim was made that the advisory
was inapplicable to those transitive dependencies.

On 2026-11-30 the project owner separately accepted the documented residual
risk for `v0.1.0-testnet.8` only, covering both `RUSTSEC-2026-0387` and
`RUSTSEC-2026-0486` under the existing guarded exception. The acceptance is
recorded in the `.8` release-intent inventory with its limitations: no new
suppression was added; the existing CI exception
(`cargo audit --ignore RUSTSEC-2026-0387`) was unchanged; an unignored
`cargo audit` still failed on the optional `crypto-bigint 0.5.5` lock entry; the
three release-target graphs excluded `0.5.5` but binary-level absence was not
proven; `rustix 1.1.5` was selected on Unix and was not suppressed; and the
acceptance did not authorize publication or waive provenance, exact-commit CI,
protection, or required human-approval checks. No audit-clean status was claimed
for `.8`. That acceptance remains scoped to the published `.8` release and is
not extended to `.9`.

## `.9` acceptance: `RUSTSEC-2026-0387` only

`RUSTSEC-2026-0387` is reassessed against the `.9` lockfile. The optional
`crypto-bigint 0.5.5` lock entry remains present and outside the active graph;
the active graph uses `crypto-bigint 0.7.9` on the patched `>=0.7.6` line. The
guarded exception and its fail-closed graph checks are unchanged, no new
suppression is added, and an unignored `cargo audit` still exits 1 solely for
this advisory.

For `v0.1.0-testnet.9` only, the owner accepted the documented residual risk of
`RUSTSEC-2026-0387` on 2026-12-01 under the existing guarded exception. The
recorded limitations are:

- An unignored `cargo audit` still fails on `RUSTSEC-2026-0387` for the optional
  `crypto-bigint 0.5.5` lock entry.
- `crypto-bigint 0.5.5` is absent from the three intended release-target graphs
  (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, and
  `x86_64-pc-windows-msvc`), which select `0.7.9`, but graph absence is not
  binary absence and non-exploitability is not claimed.
- `RUSTSEC-2026-0486` is resolved by `rustix 1.1.6`, is not part of this
  acceptance, and has no suppression.
- The `.7` and `.8` acceptances remain scoped to their releases and are not
  extended or reused.
- The acceptance is draft-only and does not authorize publication, mainnet, or
  waive provenance, exact-commit CI, tag, environment, attestation, or
  human-approval controls.

`RUSTSEC-2026-0486` is resolved by `rustix 1.1.6` and is no longer reported.
That is a dependency fix, not an advisory acceptance. The repository still does
not claim audit-clean status because `RUSTSEC-2026-0387` remains. Five
unmaintained advisories (`RUSTSEC-2026-0543` for `chrono`, `RUSTSEC-2024-0388`
for `derivative`, `RUSTSEC-2026-0370` for `zvariant`, `RUSTSEC-2026-0372` for
`zvariant_derive`, and `RUSTSEC-2026-0371` for `zbus_names`) are informational
warnings with no severity. They are not accepted advisories and do not change
the audit exit status.

## `.9` advisory matrix

Re-derived against the `.9` lockfile. "Active" means the package is reachable in
`cargo tree --locked --target all`, not merely present in `Cargo.lock`.

| Advisory | Package | Locked | Class | Active build graph |
| --- | --- | --- | --- | --- |
| RUSTSEC-2026-0387 | `crypto-bigint` | 0.5.5 | vulnerability | No; `0.7.9` is active |
| RUSTSEC-2026-0486 | `rustix` | 1.1.6 | resolved (patched `>=1.1.6`) | Linux and macOS select the patched release; Windows does not build `rustix` 1.x |
| RUSTSEC-2026-0543 | `chrono` | 0.4.45 | unmaintained | No |
| RUSTSEC-2024-0388 | `derivative` | 2.2.0 | unmaintained | No |
| RUSTSEC-2026-0370 | `zvariant` | 4.2.0 | unmaintained | No |
| RUSTSEC-2026-0372 | `zvariant_derive` | 4.2.0 | unmaintained | No |
| RUSTSEC-2026-0371 | `zbus_names` | 3.0.0 | unmaintained | No |

`RUSTSEC-2026-0543` and `RUSTSEC-2026-0371` are new relative to the advisories
named in the `.8` record and are inactive lockfile entries. The `zvariant`,
`zbus_names`, and `derivative` subtrees are resolved for no target, including
`x86_64-unknown-linux-gnu`. Unmaintained notices do not change the audit exit
status. The `paste 1.0.16` entry is the repository's own
`support/paste-shim` patch, not a registry dependency.

Gate results for the `.9` candidate at the time of this record:
`cargo deny check` reports advisories, bans, licenses, and sources OK;
`python3 support/check_dependency_policy.py --require-inactive` passes;
`cargo audit --ignore RUSTSEC-2026-0387` exits 0;
`cargo audit -D unsound --ignore RUSTSEC-2026-0387` exits 0; and an unignored
`cargo audit` exits 1 solely for `RUSTSEC-2026-0387`. The existing guarded
exception and its fail-closed graph checks are unchanged, and no advisory is
newly suppressed.

The `.9` acceptance is limited to `RUSTSEC-2026-0387` and is recorded in the
`.9` release-intent inventory. It does not authorize publication or mainnet and
is not inferred from the `.7` or `.8` acceptance. Final release controls remain
outstanding.

## serde_json advisories resolved for the Mainnet candidate (`RUSTSEC-2026-0649`, `-0650`, `-0659`)

Recorded advisory facts (RustSec database, queried 2026-12-11):

| Advisory | Affected line | Patched | Subject |
| --- | --- | --- | --- |
| `RUSTSEC-2026-0649` | `>=1.0.131, <1.0.157` | `>=1.0.157` | Deserializing `RawValue` from a `Map` could skip JSON validation |
| `RUSTSEC-2026-0650` | `>=1.0.29, <1.0.157` | `>=1.0.157` | Parsing an untrusted `Value` could overflow the stack and bypass the nesting limit |
| `RUSTSEC-2026-0659` | `>=1.0.105, <1.0.156` | `>=1.0.156` | Deserializing a `bool` map key could produce a non-UTF-8 error message |

`Cargo.toml` pins `serde_json = "=1.0.157"` and `Cargo.lock` records `1.0.157`
with the registry checksum `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc`.
The lockfile change is limited to the `serde_json` version and checksum; no
transitive dependency was added, removed, or upgraded. `cargo tree --locked`
selects `serde_json 1.0.157` with the same `itoa`, `memchr`, `serde`,
`serde_core`, and `zmij` set as before. `cargo audit` no longer reports any of
the three advisories, and no ignore or suppression was added for them.
`THIRD_PARTY_LICENSES.md` was regenerated with the pinned `cargo-about`; the
only difference is the `serde_json` version label, because the license text is
unchanged. `cargo deny check` and the license allowlist continue to pass.

This remediation is a narrow patch-level update, not a general dependency
refresh. It does not alter `RUSTSEC-2026-0387`, which remains a guarded
exception: `crypto-bigint 0.5.5` stays an optional lockfile entry outside the
active graph, `cargo audit --ignore RUSTSEC-2026-0387` remains required in CI,
and the inactive-graph guard in `support/check_dependency_policy.py` is
unchanged. No Testnet or Mainnet release acceptance is inherited from this
change. An unignored `cargo audit` still exits nonzero solely for
`RUSTSEC-2026-0387`; that residual is recorded, not waived.

## Mainnet-only time-bounded acceptance for `RUSTSEC-2026-0387`

The 2026-12-11 recheck found no supported narrow removal for the Mainnet
candidate: `crypto-bigint 0.5.5` remains outside the three release-target
graphs, no patched release below `0.7.0` exists, `k256 0.13.x` and
`elliptic-curve 0.13.x` are terminal, `alloy-primitives 1.7.3` is the newest
published release, and the `cargo update --precise` attempts fail the
`elliptic-curve 0.13.8` `^0.5` requirement. An unignored `cargo audit` still
exits 1 for `RUSTSEC-2026-0387`; the ignored audit is an exception, not
advisory clearance.

A Mainnet-only time-bounded acceptance is recorded with expiry 2027-01-10 or
on a lockfile/graph change, whichever is earlier. The exact commands, results,
and recorded scope are in `docs/MAINNET_DEPLOYMENT_AUDIT.md` section 10.1.1
and `docs/MAINNET_SECURITY_DECISIONS.md`.
The acceptance is not advisory clearance, does not make `cargo audit` clean, and
does not authorize publication. A Mainnet release must not inherit the `.9`
Testnet acceptance or claim an audit-clean status.

For `v0.1.0-mainnet.4`, the `.3` acceptance does not carry forward: the
candidate's lockfile change (the root package version line) triggers the
recorded expiry condition, even though the `crypto-bigint` dependency graph
is unchanged. A `.4`-scoped acceptance with the same 2027-01-10 bound is
recorded in `docs/MAINNET_SECURITY_DECISIONS.md` for `.4` only and is not
inherited from `.1`, `.2`, or `.3`. An unignored `cargo audit` still fails on
`RUSTSEC-2026-0387`; this is not advisory clearance.


## Mainnet.5-specific time-bounded acceptance for RUSTSEC-2026-0387

The `.4` history above is preserved intact. For `v0.1.0-mainnet.5` only, the
owner accepted the documented residual risk of `RUSTSEC-2026-0387` under the
existing guarded exception, conditional on revalidating that the affected
`crypto-bigint 0.5.5` entry remains outside the active build graph and that the
existing guarded audit exception (`cargo audit --ignore RUSTSEC-2026-0387`) is
retained in CI. The acceptance was revalidated on `2026-12-16` and expires at
the earliest of `2027-01-10`, first publication of `v0.1.0-mainnet.5`, or any
further lockfile or dependency-graph change. It is not an advisory-clean claim,
does not add a suppression, and is not inherited from the `.4`, earlier
Mainnet, or Testnet `.9` acceptances. It does not authorize publication,
Genesis activation, RevenueController Phase 2, or real-INJ spending.

Revalidation evidence for `v0.1.0-mainnet.5` on `2026-12-16`:
`python3 support/check_dependency_policy.py --require-inactive` passes;
`cargo tree --locked --all-features --target all -i crypto-bigint@0.5.5`
returns no matching active dependency; the active graph uses
`crypto-bigint 0.7.9`; and `.github/workflows/ci.yml` retains
`cargo audit --ignore RUSTSEC-2026-0387` plus the inactive-graph guard. An
unignored `cargo audit` still fails on `RUSTSEC-2026-0387`.


## Mainnet.6-specific time-bounded acceptance for RUSTSEC-2026-0387

The `.5` history above is preserved intact and expired at first publication of
`v0.1.0-mainnet.5`. For `v0.1.0-mainnet.6` only, the owner accepted the
documented residual risk of `RUSTSEC-2026-0387` under the existing guarded
exception, conditional on revalidating that the affected `crypto-bigint 0.5.5`
entry remains outside the active build graph and that the existing guarded
audit exception (`cargo audit --ignore RUSTSEC-2026-0387`) is retained in CI.
The acceptance was revalidated on `2026-12-23` and expires at the earliest of
`2027-01-10`, first publication of `v0.1.0-mainnet.6`, or any further lockfile
or dependency-graph change. It is not an advisory-clean claim, does not add a
suppression, and is not inherited from the `.5`, `.4`, earlier Mainnet, or
Testnet `.9` acceptances. It does not authorize publication, Genesis
activation, RevenueController Phase 2, or real-INJ spending.

Revalidation evidence for `v0.1.0-mainnet.6` on `2026-12-23`:
`python3 support/check_dependency_policy.py --require-inactive` passes;
`cargo tree --locked --all-features --target all -i crypto-bigint@0.5.5`
returns no matching active dependency; the active graph uses
`crypto-bigint 0.7.9`; and `.github/workflows/ci.yml` retains
`cargo audit --ignore RUSTSEC-2026-0387` plus the inactive-graph guard. The
`.6` lockfile change is the crate's own version line only; the dependency graph
is otherwise unchanged. An unignored `cargo audit` still fails on
`RUSTSEC-2026-0387`.
