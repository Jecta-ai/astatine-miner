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

## RUSTSEC-2026-0486 disclosure (no suppression)

Recorded advisory facts: `RUSTSEC-2026-0486` is an informational unsoundness
advisory for `rustix` releases `>=1.0.0, <1.1.6`. The affected `rustix::fs`
extended-attribute functions (`getxattr`, `lgetxattr`, `fgetxattr`, `listxattr`,
`llistxattr`, and `flistxattr`) can mark unwritten bytes as initialized when
given a zero-length buffer. The patched release line is `>=1.1.6`; the `0.38`
series is not affected because it does not expose the affected `Buffer` API.

The candidate lockfile selects `rustix 1.1.5` on Unix through `crossterm 0.29.0`
and `tempfile 3.27.0`. The advisory is disclosed here and in the `.8` release
notes. No suppression is added for `RUSTSEC-2026-0486`, no dependency upgrade is
included in this metadata candidate, and no claim is made that the advisory is
inapplicable to these transitive dependencies. A `.8` risk decision remains a
future human release gate.

## .8 advisory decision status

The `.7` acceptance recorded above is preserved as published history and remains
scoped to `v0.1.0-testnet.7`; it is not converted into, or extended to, `.8`. On
2026-11-30 the project owner separately accepted the documented residual risk
for `v0.1.0-testnet.8` only, covering both `RUSTSEC-2026-0387` and
`RUSTSEC-2026-0486` under the existing guarded exception. The acceptance is
recorded in the `.8` release-intent inventory with its limitations: no new
suppression is added; the existing CI exception
(`cargo audit --ignore RUSTSEC-2026-0387`) is unchanged; an unignored
`cargo audit` still fails on the optional `crypto-bigint 0.5.5` lock entry; the
three release-target graphs exclude `0.5.5` but binary-level absence is not
proven; `rustix 1.1.5` is selected on Unix and is not suppressed; and the
acceptance does not authorize publication or waive provenance, exact-commit CI,
protection, or required human-approval checks. No audit-clean status is claimed
for `.8`.

## RUSTSEC-2026-0486 disposition for the `.9` candidate

This is a fresh `.9` assessment. It does not extend, convert, or carry over the
`.8` acceptance, and it records no new acceptance for `.9`.

Re-derived facts from the `.9` lockfile and the RustSec database: `rustix 1.1.5`
is selected, and the patched line is `>=1.1.6`; the `0.38.44` entry is unaffected
because `unaffected = ["< 1.0.0"]`. The advisory is `informational = "unsound"`,
so it is reported by `cargo audit` as a warning and does not change the audit
exit status under the repository's default configuration. `cargo audit
--ignore RUSTSEC-2026-0387` exits 0; an unignored `cargo audit` exits 1 solely
because of `RUSTSEC-2026-0387`; `cargo audit -D unsound --ignore
RUSTSEC-2026-0387` exits 1 with `RUSTSEC-2026-0486` as the only denied warning,
which is the direct evidence that the advisory is present and unsuppressed. No
suppression is added for `RUSTSEC-2026-0486`.

Unlike the inactive `crypto-bigint 0.5.5` lock entry, `rustix 1.1.5` is inside
the active build graph on Linux and macOS. `cargo tree --locked --target
x86_64-unknown-linux-gnu -i rustix@1.1.5` resolves it through `crossterm 0.29.0`
(reached via `ratatui-crossterm 0.1.2` from `ratatui 0.30.2`) and through
`tempfile 3.27.0`. Both consumers declare `rustix` only for `cfg(unix)`, so the
same query for `x86_64-pc-windows-msvc` reports nothing to print: the Windows
targets do not ship or compile `rustix 1.1.5` at all. The advisory is
nevertheless function-scoped: it affects `rustix::fs::getxattr`, `lgetxattr`,
`fgetxattr`, `listxattr`, `llistxattr`, and `flistxattr`, which misbehave only
when a caller passes a zero-length buffer. Neither active consumer references
`xattr` anywhere in its source tree, and this repository's `src/` does not call
those functions, so the precondition cannot arise from this codebase. On Unix the
affected module is compiled, but the affected functions are generic over the
buffer type and are never monomorphized without a call site.

A lockfile-only remedy is available and was evaluated but not adopted here:
`cargo update -p rustix@1.1.5 --precise 1.1.6` satisfies the `^1.1.4`
requirement from `tempfile 3.27.0` and the `^1.0.0` requirement from
`crossterm 0.29.0`, and `1.1.6` is present in the local registry cache. The
verified cost is eight changed lines in `Cargo.lock` (the version, the checksum,
and six disambiguated references), two changed version strings in
`THIRD_PARTY_LICENSES.md`, and no change to `Cargo.toml`, `deny.toml`, or
`about.toml`; the license expression and license files are identical between
`1.1.5` and `1.1.6`, so no notice text or summary count changes. It is excluded
from this change because it is a separate, reviewable dependency update rather
than part of a finalization-liveness fix, and because adopting it requires
rewriting this disposition. `rustix 1.1.5` therefore remains selected and
unsuppressed for the `.9` candidate.

## `.9` advisory matrix

Re-derived against the `.9` lockfile. "Active" means the package is reachable in
`cargo tree --locked --target all`, not merely present in `Cargo.lock`.

| Advisory | Package | Locked | Class | Active build graph |
| --- | --- | --- | --- | --- |
| RUSTSEC-2026-0387 | `crypto-bigint` | 0.5.5 | vulnerability | No; `0.7.9` is active |
| RUSTSEC-2026-0486 | `rustix` | 1.1.5 | unsound (informational) | Linux and macOS; not Windows; functions unreachable |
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
`cargo audit --ignore RUSTSEC-2026-0387` exits 0. The existing guarded
exception and its fail-closed graph checks are unchanged, and no advisory is
newly suppressed.

No `.9` risk acceptance is recorded here. A `.9` release decision remains a
separate human gate that must be made explicitly and must not be inferred from
this disposition, from the `.7` acceptance, or from the `.8` acceptance.
