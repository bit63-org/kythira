## TODO: Outstanding Tasks and Improvements

**Last Updated**: November 20, 2026 (the three spec tables re-checked
against every `.kiro/specs/*/tasks.md` on `main` and the open pull
requests: ten finished specs moved to "Complete since August 28", two
finished specs that never had a row (`verifiable-ledger`,
`service-colocation`) given one, `redis-general-data-types` moved to
"Partially Implemented", the service specs written November 13-17
and the three follow-up specs written November 19 given rows, with
their open PRs named. The October 23 pass
before it moved seven specs and brought the alternate-CoAP arm64, EC2
id-claim and OCI debug-leftover entries up to date; the October 4 pass
below and the test-count and warning tables further down are dated
readings and keep their own dates)

**Re-checked October 4, 2026.** Entries closed or corrected in this pass, each
verified against the tree rather than against older prose:

- `membership_change_leader_crash_property_test`'s contention failure is
  fixed (`b050a33`, its protocol timings now scale with
  `KYTHIRA_TEST_TIMEOUT_SCALE`), so its "fix is unwritten" entry is closed.
- `gcp_privateca_provider_real_test`'s 403 is fixed and the gRPC
  `credential_source.headers` hypothesis this file still called "live" was
  refuted; the cause was gRPC mangling the token URL's query string, patched
  in `vcpkg-overlays/grpc/`.
- The two `CMakeLists.txt` gate follow-ups under the `CONFIG_COAP_TRANSPORT`
  entry (the ungated `pkg_check_modules(LIBCOAP ...)` and the gRPC block's
  `if(gRPC_FOUND AND Protobuf_FOUND)` sitting outside its gate) are both done.
- The `51702` port collision cited as a live retry example is fixed (port 0
  via `bound_port()`).
- `cloud-object-persistence` task 19 and `grpc-transport` task 13 are closed;
  the "still owed" and "narrow remainder" notes that said otherwise are
  corrected.
- `coap-transport-multi-raft` (9/14) and `elastic-shard-capacity` (17/17) are
  no longer "Not Started".
- The Alibaba CloudMonitor bullet no longer says no account exists.

For a dated history of what changed and why, see [CHANGELOG.md](CHANGELOG.md).

## Current Status

The project is **PRODUCTION READY** ✅ with a 99%+ test pass rate.

- **432/432 tests passing, 0 failures, 0 errors, 0 skipped** on the full
  `ci_full_defconfig` suite, on all four `Build & Test` legs (`g++-13`/
  `clang++-18` × x64/arm64) — 432 on every leg, not 432 in aggregate. Read
  off the JUnit artifacts of a specific green run rather than asserted — run
  [31385274717](https://github.com/bit63-org/kythira/actions/runs/31385274717),
  commit `0d172fe`, August 10, 2026. Counting note, re-verified against that
  run's `testcase` names rather than carried over: the `ion_*` binaries are
  **not** in the 432 (0 present), since the `ion` vcpkg feature is opt-in and
  absent from the default CI install; the `grpc_*` binaries **are** (3
  present), since `grpc` is an unconditional `vcpkg.json` dependency.
  - **The `Full suite (boost future backend)` leg reads 435, and that is not a
    competing figure.** Its artifact is a strict superset of a `Build & Test`
    leg's — the same 432 plus `boost_backend_migration_guide_example_test`,
    `boost_future_concept_compliance_property_test` and
    `boost_future_continuation_and_collector_property_test`, which exist only
    on a boost-backend build. Verified as a set difference against this run's
    own artifacts, not inferred from the totals. Recorded because a number read
    off that leg has been taken for a correction to this one before, and the
    two are counting different suites.
  - **Treat this as a floor, not the figure**, and **never revise it by
    arithmetic.** This line's whole value is that it was read off the JUnit
    artifacts of a named green run; a count derived by adding the tests a PR
    introduced would look identical while being unverified. When it goes
    stale, re-read it the same way — download the four `test-results-*`
    artifacts from a green run and sum the `testsuite` `tests` attributes —
    and name the new run here.
  - The previous figure was **430**, from run 31317748177 (commit `ec5fb02`,
    August 9, 2026). The two added between them are
    `proxygen_implementation_interop_test` and `accept_post_negotiation_test`,
    and **nothing was removed** — established by differencing the two runs'
    `testcase` name sets, not by subtracting the totals, so a coincidental
    one-added-one-removed could not hide inside a matching arithmetic. That
    reconciliation is offered as a sanity check on the new reading, and is
    explicitly *not* how the 432 was obtained. Before that the figure was
    **403**, from run 30947491385 (commit `1a52e1f`, August 4, 2026).
- The `ca_cluster_node_test`/`ca_cluster_node_rpc_tls_test`/
  `ca_cluster_node_rpc_tls_restart_test` family's own intermittent SIGTERM-
  shutdown hang (see "Known Follow-ups" below) is fixed and verified, not
  just believed fixed
- All specifications complete across all 8 feature areas (membership change now complete),
  plus peer-to-peer log replication/gossip catch-up, state machine examples, the
  stdexec future backend, the Folly-vs-stdexec performance benchmark suite,
  RPC-internal mTLS for `ca_cluster_node`, Kconfig-based build configuration,
  Boost.Beast and Proxygen as two additional opt-in HTTP transports, a fourth
  (gRPC/HTTP2) transport, three additional RPC serializers (CBOR, Protocol
  Buffers, Amazon Ion) alongside the default JSON one, and Azure and GCP
  joining AWS as supported cloud providers
- `.kiro/specs/` now holds **73** per-feature spec directories (re-counted
  October 4, 2026 with `ls -d .kiro/specs/*/`; it was 58 on September 10, and
  45 for a month before that while thirteen were added). None has zero
  implementation commits any more: `coap-transport-multi-raft`, the last two
  this line named, is at 14/14 and `elastic-shard-capacity` at 17/17. (This also said
  `alibaba-cloud-services` had its vendor-fact spike open; that spec was
  audited task by task and closed on October 2, 2026 — see "Pending
  Specifications".) (This said *three* when it was written on
  September 3, naming `redis-compatible-kv` first. That one landed as PR #313
  while this change was in CI, at 14/14.)
- **Builds clean with no *errors*. It does not build with no warnings** — the
  second half of what this line used to claim was never true, and is now
  settled against CI's own logs rather than against one developer machine.
  Read off run
  [33997439418](https://github.com/bit63-org/kythira/actions/runs/33997439418),
  commit `d782b6b`, September 5, 2026. One run, so every leg below compiled
  the same source under the same `configs/ci_full_defconfig` and the counts
  are comparable to each other; each of these jobs concluded `success`:

  | Leg | Compiler warnings | Errors |
  | --- | --- | --- |
  | `Build & Test (g++-13, x64)` | 144 | 0 |
  | `Build & Test (g++-13, arm64)` | 144 | 0 |
  | `Build & Test (g++-14, x64)` | 202 | 0 |
  | `Build & Test (clang++-18, x64)` | 160 | 0 |
  | `Build & Test (clang++-18, arm64)` | 160 | 0 |
  | `Coverage (clang++-18)` | 179 | 0 |
  | `Ion Serializer Build (g++-14, x64)` | 6 | 0 |

  - **They are not GCC-14-specific**, which was the open question the
    September 2026 g++-14 work raised. The 94 `-Wdeprecated-declarations` and
    3 `-Wmissing-requires` are the *same sites* on g++-13 and g++-14 —
    established as a set difference over `file:line:column`, not by comparing
    totals, so a coincidental one-added-one-removed could not hide inside
    matching counts — and the 94 appear under clang++-18 as well. GCC 14's
    own contribution is 41 further `-Wunused-result` sites, 2 further
    `-Wstringop-overflow=` and all 3 `-Wfree-nonheap-object`.
  - Composition of the 202 on the g++-14 leg, counted by occurrence (57
    distinct source sites, since a warning in a header is re-reported per
    translation unit): 94 `-Wdeprecated-declarations` — 48 `folly::init` in
    48 test mains, 32 OpenSSL 3.0 `EC_KEY_*` from 8 sites in
    `include/raft/acme_jws.hpp`, 14 `httplib::set_url_encode` in
    `include/raft/oci_http_client.hpp` — plus 66 `-Wunused-result`, 36
    `-Wstringop-overflow=`, 3 `-Wmissing-requires` and 3
    `-Wfree-nonheap-object`.
  - **Only the deprecations are diagnosed in code with anything to fix.**
    Every `-Wunused-result` and every `-Wmissing-requires` is in `tests/`;
    the two GCC-only diagnostics point either into libstdc++ headers or at
    one `memcpy` in `include/raft/test_state_machine.hpp` (the reference
    state machine the tests, the examples and `cmd/chaos_node` /
    `cmd/multi_raft_node` all share), and that one is a false positive — see
    below.
  - `-Wstringop-overflow=` and `-Wfree-nonheap-object` are **GCC false
    positives**, and their own text says so. Both fire after deep inlining
    through `std::allocator`, at value ranges GCC only prints when
    value-range propagation has given up: the delete is "called on pointer
    `<unknown>` with nonzero offset `[1, 9223372036854775807]`" in
    `/usr/include/c++/14/bits/new_allocator.h`, inlined from
    `encode_kv_command` in `tests/multi_raft_kv_workload.hpp`, and half the
    `-Wstringop-overflow=` are a `memcpy` "specified bound
    18446744073709551611", i.e. `(size_t)-5`. The originating code is
    correct — `test_state_machine.hpp:225` `memcpy`s four bytes into a
    `std::vector<std::byte>` that the line above it resized to hold them.
    clang++-18 reports neither class.
  - Nothing is suppressed and the C++ build sets no `-Werror` anywhere; the
    `WarningsAsErrors` and `FAIL_ON_WARNINGS` gates recorded further down
    this file are clang-tidy's and Doxygen's, not the compiler's, and this
    line was never about them.

  See "Known Follow-ups" for which of these are worth fixing and which are
  not.
- Both Folly-decoupling follow-up gaps closed for `tests/`/`certificate_authority`:
  test-bootstrap backend-conditional gating (PR #93) and per-target rather than
  subdirectory-level Folly CMake gating (PR #94) — see "Known Follow-ups" below
- Coverage floor: 88.85% **function** coverage, set from CI's own measurement
  (see `coverage_floor.txt` — that file is the authority; this line has drifted
  from it before). Line coverage, which the gate does *not* enforce, is 86.73%.

---

## Completed Specifications (All 8/8 Complete)

| Spec | Tasks | Status |
|------|-------|--------|
| Raft Consensus | 287/287 | ✅ Complete — includes Phase 5 multi-node testing (700–731) |
| HTTP Transport | 17/17 | ✅ Complete — A+ SSL/TLS, 931K+ ops/sec |
| CoAP Transport | 26/26 | ✅ Complete — DTLS, block transfer, 30K+ ops/sec |
| Folly Concept Wrappers | 55/55 | ✅ Complete — full wrapper ecosystem |
| Network Simulator | 26/26 | ✅ Complete — connection pooling, lifecycle management |
| Network Concept Template Fix | all | ✅ Complete — unified single-parameter concepts |
| Certificate Authority | 35/35 | ✅ Complete — local CA, `ca_service`/`ca_cluster_node`, ACME (RFC 8555/8738), fingerprint-pinned bootstrap; task 31's real-EC2 failover test passed on x64 and arm64 (Real Cloud Tests run 37510899453, October 6, 2026), and its LocalStack test runs against stock LocalStack in CI |
| Membership Change | 20/20 | ✅ Complete — joint consensus (Raft §6) add/remove server, joint quorum, config-entry apply path, follower update, node recovery on restart; found already substantially implemented, `tests/node_recovery_unit_test.cpp` added to close the one real gap |

---

## Pending Specifications

The table above tracks the original 8 major feature areas; `.kiro/specs/`
has since grown to 109 per-feature spec directories (November 19, 2026), most now complete (see
`doc/CHANGELOG.md` for their individual completion entries). The specs
below are the ones that are not, split into two tables since they're
different kinds of "not done": genuinely never started (only a design/
requirements doc exists, zero implementation commits) versus a real,
ongoing partial state (some tasks done, specific ones outstanding) — kept
separate rather than folded into one list so each entry's actual status is
unambiguous at a glance. A third table, first, holds specs that are
*done* but whose rows are kept because the findings live in them.

### Complete since August 28, rows kept for their record

Four specs that sat in the "Not Started" table below from the day they were
written, and were carried there through completion because their Notes column
is where the findings were being recorded. All four are done; they move out of
"Not Started" on September 3, 2026 rather than being deleted, because the rows
are the only place several refutations are written down in one paragraph.

| Spec | Tasks | Notes |
|------|-------|-------|
| `multi-raft-performance` | **27/27** | **Added to this table August 28, 2026 — it was never on it**, which is the drift pattern this file documents, in the direction of an untracked *in-progress* spec rather than an untracked finished one. Tasks 1–4, 6 and 10 built the measurement apparatus: a transport-independent KV workload, movable handles over the three non-movable HTTP transports, a fixture per transport, `kv_cluster` with a closed-loop driver, and the statistical method that decides whether a row may be quoted at all (`k_required_repetitions` = 5, `k_unstable_spread` = 10%, and a `repeated_result` that prints NO headline rather than a weakly-supported one). Task 5 closed August 28 on a paired 60-run Release control run back to back on one machine: `main` shows the Proxygen refusal storm in **60 of 60** runs at 170 per run with a 25.4 s tail, the per-target session pool shows **0 in 60** with a 3.7 s max. Note carefully what that box does **not** claim — the teardown SEGV the task was named for occurred in *neither* arm, and zero in 60 excludes the documented 1-in-10 rate at 95%, so it is ticked for the storm and says so. The withdrawal behind that: three sessions of task-5 ASan measurement were reading a **mis-linked binary** — `RelWithDebInfo` has no vcpkg imported configuration, so CMake fell back to `DEBUG` and linked `libproxygen.a`/`libfolly.a` built *without* `NDEBUG` into TUs compiled *with* it, and `NDEBUG` changes those classes' layouts (`sizeof(HTTPSessionBase)` 1624 vs 1632). Every ASan conclusion from that window is withdrawn; the fix is `CMAKE_MAP_IMPORTED_CONFIG_RELWITHDEBINFO` in `CMakeLists.txt`. **Task 8 closed August 29 and it refuted two of the spec's own hypotheses.** The concurrency and distribution axes now sweep in-flight 1/8/64 in both key distributions, with replication counted in the harness (`rpc_counters` on `kv_cluster`, read through `transport_client_handle`, never in production code). Two runs of eight rows, 40 repetitions each, zero elections and zero failed operations in all 80 windows. **H2 is refuted**: RPCs per committed entry stays between 3.74 and 6.64 across a 64-fold concurrency range, where "N submissions, N rounds" predicts it tracks N. **H1 is refuted as stated**: exactly right at one in flight (1.03 entries per AppendEntries) and wrong above it (up to 48.7), with the AppendEntries rate flat at 4659–5499/sec while offered load rises sixteen-fold — the round is tick-driven, so this is incidental coalescing and it buys no throughput — a mechanism **task 11 later corrected**, see below. **H7 is confirmed and sharper than written**: hot-group throughput never rises, falling monotonically from one operation in flight. The methodological point worth carrying forward is that the ratios replicated to within 1% across two runs whose throughput differed by up to 34%, so they decide hypotheses on a machine where no throughput headline is quotable. **Task 5a is closed too**, root-caused on a 6-in-6 ten-second ASan reproducer — a Beast `asio_strand_executor` outliving the `io_context` it was made from, so Asio's `~strand_impl` dereferences a `strand_executor_service` the `io_context` already destroyed, held open by `error_handler`'s delayed retry on Folly's process-wide Timekeeper. The fix is a `std::shared_ptr<void>` keeper threaded through four signatures, and its **declaration order is the whole of it**: 0 faults in 6 runs with 77 repetitions against 6 in 6 with 6. **Task 9 closed the same day and confirmed H5 with a linear curve**: `read_state` returns 146.08 / 146.01 / 146.00 bytes per stored key at shard sizes of 100 / 1000 / 5000, and a separately-configured row agreed at 146.03. Read it in ops/sec and the sweep falls four-fold and looks like a regression; read it in bytes/sec and it rises twelve-fold — which is why Requirement 2.4 demands both. The taxonomy also priced linearizability at **7400x in p50** (a local stale read at 0.8 us against a linearizable point read at 5940 us) and turned up something unlooked-for: **the point read is the expensive one**, since `GET` is submitted as a proposal and pays a log entry and a replication round while `read_state` pays only a heartbeat quorum, so reading a whole 250-key shard beats reading one key in it. **Task 11 closed August 29 and refuted a third hypothesis while correcting task 8's mechanism.** Tier A now exists in this suite as `fabric_transport`, a fixture with the same shape as the three HTTP ones over the in-process message fabric, so every row can be taken with and without a wire and the transport component comes from the A→B delta rather than from a counter in production code (Requirement 8.2). Every row now carries its tier and prints Requirement 3.3's "not a like-for-like comparison" at the point of the number. `routing_mode` has three values rather than two so the two attributed arms differ *only* in which `submit_command` overload runs — `by_key`'s leader discovery costs more shard-map lookups than the lookup being priced, and differencing against it would have reported routing several times too large. **H6 is refuted in the opposite direction**: sweeping the host tick 1 → 20 ms, every percentile *falls* as the clock slows (p50 22.1 → 9.8 ms) and throughput rises 2.3x, with no floor visible at any cadence — the p50 at a 20 ms tick is half the tick period. **H2 is confirmed on the tick axis** after task 8 refuted it on the concurrency axis: RPCs per committed entry falls 5.41 → 2.23 and 6.05 → 2.24 in two runs, monotone and agreeing to 2.6%, toward a floor of ~2, so a fast tick does not batch less, it re-sends. **Task 8's "the round is tick-driven" is wrong**, and the sweep is what shows it: the wall-clock gap between AppendEntries on one of the eight replication streams is 1.89–2.26 ms across a twentyfold change in the clock, so at a 20 ms tick a stream issues about nine rounds per tick; response-driven pacing fits both axes and is offered as a hypothesis, not a finding. The decomposition itself puts **transport plus wire serialization at 57–58%** of one committed operation and the consensus core at 41–42%, both resolved against their inputs' spread, with the residual named as `(routing at Tier A) − (routing at Tier B)` rather than as slack. **Routing is not where the time goes**: at one operation in flight the two overloads differ by 72.9 and 37.9 µs against bands of 262.5 and 299.4 µs, not resolved in any of four runs — reported as an upper bound of ~300 µs rather than as a point estimate the next run contradicts. **Task 12 closed August 29 and its first run found a defect in the statistics.** The measurement itself now lives in `tests/multi_raft_benchmark_rows.hpp`, shared by the CI-registered suite and a new report binary through a three-callback `row_observer` — the spec asks for both a regression subset (Requirement 12) and a subset-selecting report generator (11.6), and two programs measuring different things would make the artifact describe rows CI never ran. `tests/multi_raft_performance_report.cpp` carries a 35-row catalog as data with `--list` and `--axis` / `--scenario` / `--tier` selectors, abandons a row whose precondition failed rather than the run, and writes a timestamped CSV and JSON pair to `test_results/` that is self-describing per 11.5 — tier and what it forbids, both serializers, load mode *and its controlling parameter*, verdict, per-cause tally, replication counters, machine, and every repetition rather than only the median. An absent value is `null` in JSON and an **empty cell** in CSV, never `0`. Open-loop load (4.1, 4.2) offers a fixed rate on a schedule computed before the window and measures each operation from its **intended start time**; `_mean_schedule_lag` is on every row because a bounded worker pool cannot serve a true open loop, and when it falls behind the offered rate silently becomes the closed-loop rate. **The defect the first open-loop run exposed**: in open loop the rate is an *input*, so the throughput spread is ~0.0% whatever the system did, and `verdict()` would have stamped `stable` on every open-loop row ever taken — including one whose repetitions ranged from a 682 µs p50 to an 84,704 µs p50. `governing_spread()` now switches on the load mode and both spreads are printed with the governing one named. **An unasked-for corroboration of task 11**: at 300 ops/sec offered, entries per AppendEntries is exactly 1.00 and RPCs per committed entry is 10.1–11.0, against 4.7 and ~4.0 at sixteen in flight closed-loop — the batch tracks proposals outstanding per group, and the rounds per commit rise because the tick keeps firing regardless. **Task 13 closed the same day, and the graceful-shrink check found a defect.** The report binary was built and **run** under all three future backends on one machine back to back, each reporting its own backend in the machine block (13.5) — folly 2168.2, boost 1568.2, stdexec 2034.1 ops/sec on the Tier A smoke row, which are recorded as evidence the matrix runs and emphatically **not** as a backend comparison (one row of forty operations, 12–20% spread, machine not quiet). The defect: the catalog omitted an unavailable row *silently*, which is precisely the failure Requirement 13.4 names — a shorter, entirely plausible table. Every `#else` in `build_catalog` now records the row and the reason; the list prints on every invocation including when it is empty, saying so, because "nothing was dropped" and "this program does not track drops" look identical otherwise; and it is in the JSON artifact as `dropped_rows`, since a consumer reading the file has no other way to tell a build that measured everything from one that measured what it could. Verified on the checked-in default configuration, which has no ion-c. The absent-Beast case drops nine whole axes rather than one row, and is named per axis. **Task 24 closed too, and it closed a hole rather than adding a feature: nothing in this suite ran in CI at all.** `multi_raft_http_benchmark_test` carries `performance;benchmark`, `ci.yml` filters `^(slow|performance|verbose|benchmark|docker)$` on every ctest invocation, and the three-hour matrix is correctly excluded by that — which is one configuration change away from "never checked". `multi_raft_regression_tier` is a second CTest entry over the **same binary** with a `--run_test` filter under labels CI does not exclude, so it costs no extra compilation; `ctest -N` under CI's exact filter selects it while the full matrix and the report smoke stay excluded. Tier A, **15.4 seconds**, dominated by five elections rather than by the workload — the tier and budget Requirement 12.4 asks the design to state, and Tier A resolves what had been an open design question, because a shared runner's socket behaviour varies by more than any regression these bounds could detect. It asserts **ratios first and on every repetition** rather than on the median (a structural regression that appears once in five is still one): completion rate 1.0, entries per AppendEntries ≥ 1.0 — an exactness check on the instrument, since the denominator counts only calls that carried something — and RPCs per committed entry in `[1.5, 60.0]`, bracketing every value tasks 8, 11 and 12 ever measured (2.2 to 11.0). The single wall-clock bound is 20 ops/sec, two orders of magnitude below the 1568–2237 measured across three future backends: it catches a cluster that elected and then committed almost nothing, and nothing else. Every constant carries its reasoning beside it, and `check_at_least` / `check_within` make "name the metric, the bound, the measured value and the tier" a property of every message rather than of whoever wrote it. An election inside a window is reported and **not** asserted. `ci.yml` needed no change — `scripts/check-test-run.sh` derives its expected count from `ctest -N` under the same filter. **The 1024→4096 B cliff — open since task 6 and carried in every handoff since — is explained, and the explanation refutes task 11's own follow-on hypothesis.** `report_value_size_sweep` reads the axis across rows in round interval, entry-bearing rounds per commit, batch size and **write amplification** (entry-sends per commit against the once-per-follower floor a commit cannot avoid), with 2048 B added to bracket the step. Two runs of five rows: `ent/AE` and round interval replicate to 2%; the 4096 B row is the known-unstable one and its amplification varies 2x run-to-run, so the direction is claimed and not the magnitude. Task 11 predicted the cliff would appear as a longer round *trip* at a flat round *count* — response-driven pacing and nothing else. **Refuted**: over a 256-fold value range the interval rises only 2.5x and smoothly (1.65 → 4.06 ms), while entry-bearing rounds per commit rise **8.3x and 9.9x**. The round count is the larger factor. **The batch size is invariant to value size** (4.03–4.89 across the whole range), which read with task 11 (flat across a twentyfold tick change) and task 8 (tracks in-flight per group) settles it: the batch is set by proposals outstanding per group and by nothing else. **The unasked-for half is the more useful one — write amplification is ~9x per follower even at 16 B**: every committed entry crosses the wire nine times to each follower before committing, against a floor of once, which is H2's redundancy claim surfacing in entry *sends* where task 8 had refuted it in RPC *counts*. Amplification is flat to 1 KiB (8.8–10.7), 14–15x at 2 KiB, and 62–76x at 4 KiB — one doubling costing a 4.4–5.4x rise in retransmission, which no other doubling on the axis does. *Why* that doubling is special is answered by a follow-on that asks the question without the byte counter Requirement 8.2 forbids: **run the same value sizes under CBOR**, which writes byte strings natively where JSON base64-expands them by 4/3 and quotes them. **The knee is a function of the ENCODED size.** Two runs: the CBOR/JSON amplification ratio is 0.87/0.85 at 1 KiB, 0.70/0.71 at 2 KiB and 0.30/0.58 at 4 KiB — falling monotonically, replicating to 1.5% at the two smaller sizes. **CBOR's amplification curve has no knee at all** (9.4–9.6 → 11.3 → 18.2–20.6, a smooth 2.0–2.2x) where JSON's rises 3.2–5.5x. That also **confirms H3 with a curve and shows the effect is not small at the top of Requirement 1.4's own range**: at 128 B the encodings are close, as H3 predicted, but at 4 KiB CBOR is **2.5x to 5.3x faster**, and the reason is not encode/decode CPU — it is that it retransmits less. The mechanism looks like a feedback rather than a threshold: CBOR's round interval is only 1.3–1.4x shorter while its amplification is 1.7–3.3x lower, a small change in the driving term producing a large one in the accumulated term. The loop is **not isolated** — the comparison cannot separate "encoded size" from anything else that differs between the two serializers, and the case says so. **Task 16 closed August 30 on a real `c5.2xlarge`, and it removed a conclusion.** `scripts/perf-cloud/run-aws-shape-1.sh` provisions one non-burstable instance, ships the *prebuilt* Release binary rather than rebuilding (the benchmark links only libstdc++, libm, libgcc_s and libc, so the same ELF runs on an Ubuntu 24.04 AMI, and rebuilding would fold a second compiler into the very delta Requirement 18.7 wants to be hardware alone), runs the measured phase under a hard ceiling, pulls the artifacts back and tears down from an EXIT trap so the failure paths are covered too. Two repetitions of a five-case sweep, six minutes each, sixteen billed minutes, **$0.09** against a pre-registered $0.11–$0.13, and the leak audit came back clean on all six resource classes both times. **The 4 KiB cliff that tasks 11a and 11b spent two sessions characterising is a property of the four-core development machine**: same binary, same configuration, eight modern cores, and the twentyfold collapse (0.047x of the 16 B rate) becomes a smooth threefold decline (0.35x) with entry-bearing rounds per commit rising 1.35x rather than 8.3–9.9x. Both measurements are correct; only one of them is about the code. **Every cloud row came back `stable`** at 0.8–3.9% spread on both runs, which no throughput row in this suite had ever managed. What survives the machine change is therefore structural: the batch is still invariant to payload (4.44–4.83 entries per AppendEntries against 4.03–4.89 locally) and **write amplification is still 6.6–8.7 entry-sends per commit against a floor of two** — the blow-up to 62–76x is local, the ~6.6x baseline is not. H6's refutation replicates in direction and halves in magnitude (1.40x on eight cores against 2.3x on four), RPCs per commit converges to 2.10 and 2.23 on the two machines — the asymptote is structural and the approach to it is hardware — and the per-stream inter-round interval moves with the machine (0.75–0.91 ms against 1.89–2.26 ms) and not with the clock, which is the strongest evidence yet for response-driven pacing. The routing bound tightened sevenfold to **≤38.2 µs, at most 11.9% of one committed operation**. Task 11b's "the knee tracks the ENCODED size" holds on the machine it was taken on and **does not generalise**: the CBOR/JSON amplification ratio is 0.92–0.99 on the cloud instance, and the case's own printed decision rule says "not encoded size" there. Task 17's one stated gap is closed too — the instance now boots with a cloud-init `shutdown -h +N` and `instance-initiated-shutdown-behavior=terminate`, the fourth ceiling and the only one that survives the controlling machine dying. **Tasks 22 and 23 closed the same day, and the comparison document's headline is a negative.** `doc/data/multi_raft_external_comparison_register.json` holds 14 records over etcd, Dragonboat, braft and TiKV, each carrying all fifteen Appendix A fields, with `scripts/render-external-register.py` owning a generated block in `doc/multi_raft_performance_comparison.md` and `--check` wired into `ci.yml`'s docs job so the two cannot drift. braft is in the register with **no number**: it publishes its QPS and latency only as PNG charts, and Requirement 9.3 forbids a number that cannot be sourced to a retrievable document. **The like-for-like table is empty**, because Requirement 3.3 forbids such a claim below Tier C and every row this spec has produced is Tier A or Tier B — discharged metric by metric, seven metrics each with what it would take, rather than once in a preamble. Reading `multi_raft.hpp` for the Tier D work turned up a documentation defect in production code: **`tick_batch_controller`'s comment described a per-group batching fallback that does not exist**, and without a controller a file-backed log writes to the page cache and never fsyncs at all — the `buffered` mode Requirement 3.5 insists be labelled not durable. **Task 18 closed the same day on a `c7g.2xlarge`** — Neoverse-V1, 8 vCPU, aarch64, two repetitions, torn down clean, $0.34 of which fifty-five minutes was an on-instance build (there is no arm64 build host here, so the Graviton row is either built there or not measured, and `run.json` records which mode produced it). **Graviton is faster and the margin grows monotonically with payload** — 1.04x at 16 B to 1.29x at 4 KiB, which a faster core would not do; a per-byte advantage points at the encode-and-copy path rather than at instruction throughput. **The structural ratios do not move across the instruction set**: entries per AppendEntries is 4.45–4.86 against x64's 4.44–4.83 and the development machine's 4.03–4.89, RPCs per committed entry converges to 2.09–2.10 on both cloud machines against a floor of two, and the routing bound reaches its tightest ever at **≤22.1 µs, at most 7.8% of one committed operation** across three machines and eight runs. Getting there found a bug that had made the task impossible: `capture-provenance.sh` could never run on aarch64, because `grep '^model name' /proc/cpuinfo` matches nothing there and `set -o pipefail` turns that grep's exit 1 into an abort — killing the script even though the `sed` at the end of the pipe succeeded, and leaving the lscpu fallback on the next line unreachable. **The durability axis was built and measured too, and its result is a negative one that blocks task 19**: a harness-supplied `tick_batch_controller` covers only **19.9–24.5%** of appended entries, because the tick opens and commits the batch inside one `tick()` call while a proposal appends on the caller's thread and a follower on its RPC handler's thread. Tier D is therefore not reachable by supplying a controller, which is what the plan for it assumed; it needs the barrier moved to the append site, a production design decision this spec is not entitled to make. The JSON-line append alone costs ~33% of throughput (H4's encode cost, now priced) and the partial barrier a further ~13%. **Task 21 closed August 31 on a GCP `n2-standard-8`** — Intel Xeon @ 2.80GHz, 8 vCPU, us-central1-a, two repetitions, deleted with a clean five-class audit, $0.10. The recorded blocker ("expired gcloud login") was wrong and finding that out was most of the work: the gcloud *user* credential is expired but the application-default credential still refreshes with `cloud-platform` scope, and what actually blocked it was `cloudresourcemanager.googleapis.com` not being enabled — so the CI service account's role bindings could not even be **read**. Once readable, **the IAM delta was zero**: the account already held `compute.instanceAdmin.v1`, `compute.networkAdmin` and `iam.serviceAccountUser`, so no role was granted and the only change to the project was enabling one read-only API. **A third machine, a second cloud vendor, and the structural ratios do not move**: entries per AppendEntries 4.46–4.84 against AWS x64's 4.44–4.83 and Graviton's 4.45–4.86; amplification at 16 B 6.84–6.95 against 6.68–6.72 and 6.74–6.81; and **RPCs per committed entry converges to 2.10 on all three cloud machines** against a floor of two — two instruction sets and two cloud vendors agreeing to three figures, which is as strong a statement as this suite can make that the quantity belongs to the algorithm rather than to anything underneath it. H6 is refuted a fourth time (1.44–1.49x) and the CBOR/JSON knee verdict is unanimous across the cloud at 0.96–1.01. The GCP audit is a re-implementation rather than a shared abstraction, because GCE has no key pairs, its boot disk is a zonal child of the instance, and its firewall rules cannot carry labels — but it needed a third safety property AWS did not: **`gcloud compute ... list` exits 0 when authentication fails**, printing a warning to stderr and nothing to stdout, so four of five queries "succeeded" blind under a deliberately invalid token. The audit now inspects stderr for the partial-failure markers and captures the two streams separately, since merging them would let a benign filter warning be counted as a surviving resource; verified in both directions. **Still open: 19 (Tier D) and 20 (Shape 2, Tier E)**, now with specs of their own — `durable-append-barrier` and `multi-raft-host-binary` — rather than prose blockers. **August 31: `durable-append-barrier` is complete, so task 19's blocker is one item rather than two.** Re-running the durability axis unchanged reports 100.0% barriered against 19.9–24.5%, at 164.1 ops/sec against 575.8 buffered and 826.2 memory. What task 19 still needs is Tier C — the host binary — and a cloud row against a provisioned volume to report the volume class and IOPS Requirement 3.4 asks for; `entries/fsync` of 1.27 on four cores says nothing about what group commit yields on a machine that can run appends concurrently. **September 3: tasks 19 and 20 are both closed and the spec is complete.** Tier D is the Tier C arm of a Shape 2 run with `--persistence file-barrier`: three host processes and the driver on one c5.2xlarge, every log on the gp3 root volume, **176.7 ops/sec stable, 21.8 ms p50**; the durable Tier E row beside it is UNSTABLE at 13.4% and its steady windows sit above Tier D, because three logs on one volume cost more than a 192 µs network. `fsyncs/sec` is absent rather than zero (the host is uninstrumented, Requirement 8.2) and the IOPS is gp3's stated baseline rather than a measurement. Comparable to nothing in the register, and now for the register's reasons alone |
| `durable-append-barrier` | **10/10** | Requirements, design and tasks written August 31, 2026; implemented the same day. **Kythira's log was not durable, and this spec existed because that was measured rather than suspected**: `.kiro/specs/multi-raft-performance/` task 19 supplied a `tick_batch_controller` exactly as `include/raft/multi_raft.hpp` documents and found a durability barrier covering **19.9% and 24.5%** of appended entries in two independent runs, the rest reaching the page cache and no `fsync` ever reaching them. The cause is placement, not tuning: `multi_raft::tick()` opens and commits the batch on the host's driver thread, while entries are appended on the **caller's** thread (`raft.hpp:1638` for a leader's `submit_command`, six more at the configuration-change sites) and on the **RPC handler's** thread (`raft.hpp:4300`/`4304` for a follower). A batch opened on one thread cannot capture writes made on another except by accident of timing, which is what the 20–25% is measuring — and it is unsafe rather than merely incomplete, since an append arriving on an RPC thread while the tick holds a batch open becomes durable only after `handle_append_entries` has already returned success. The design moves the barrier to the **advertise boundary** — before a leader counts an entry toward `match_index`, before a follower returns success — which is Raft's actual requirement, and makes it affordable with group commit; the ordering rule that makes group commit safe (assign the sequence under the lock that appends the bytes; sample the highest sequence *before* the `fsync` and publish it *after*, since sampling after would credit the barrier with writes that raced in during the syscall) is stated in the design and required to be restated in the code. Task 1 must produce a **failing** test — a coverage test that passes against today's tree is testing the wrong thing. Recommends **removing** `tick_batch_controller`, whose documented contract it cannot meet. Blocks Tier D, and says plainly that a correct implementation will make the durable configuration *slower* than today's, because today's is not doing the work. **All ten tasks closed August 31.** Task 1's failing test came back at **0%**, not the 19.9–24.5% the spec predicted, and the difference is not a discrepancy: task 19 supplied a controller whose barrier caught the fifth of the appends that raced into its window, and at the single-`node<Types>` surface there is no controller at all — `sync_log_and_directory()` was reached from `commit_batch()` and nowhere else, so a node left to itself took no barrier whatsoever. 0% is the honest floor of the same defect. The seam is `barriered_persistence_engine`, an optional extension detected with `if constexpr` so that an engine without it keeps today's behaviour exactly: `append_log_entry_sequenced` returns a `write_sequence` assigned under the same lock that writes the bytes, `barrier_through(seq)` blocks until a barrier has covered it, and `durability()` answers `none` / `buffered` / `barrier` so that Requirement 5.4's "refuse the word durable" is a method call rather than a convention. `node` gained one member, `_durable_log_index`, and the **leader's unconditional self-ack in `advance_commit_index` is now gated on it** — an entry the leader has written but not barriered is one the leader does not hold. Both response boundaries release `node`'s own mutex across the wait, which is what lets concurrent submissions join one fsync; the six configuration sites and `propose_admin_entry` keep it, deliberately, since none is on a hot path. **Measured: 8 concurrent appends, 2 barriers, every append covered**, and the ordering rule is tested rather than only asserted — a `fiu` delay inside the syscall holds one barrier open while a second write lands, and the test requires that second write to cost a second barrier, which is exactly what a "sample after the fsync" implementation would not do. `tick_batch_controller` is **removed**, with the reasoning left where the type was declared; two host unit-test cases that asserted its behaviour are deleted and a third — the persist/send/apply ordering test, for which it was incidentally the only witness — is rewritten around a store that records when it is written to. The durability axis re-run unchanged reports **100.0% barriered** against 19.9–24.5%, and the case now *asserts* it (≥0.99, the slack being counter-differencing around a window in which hosts keep ticking, not a durability gap) where it used to only print it. The cost is what the design predicted in advance and is the point rather than a disappointment: 826 ops/sec memory, 576 buffered, **164 barriered** on this four-core machine — read the last against the middle, because that difference is the fsync and nothing else |
| `multi-raft-host-binary` | **10/10** | Requirements, design and tasks written August 31, 2026; implemented the same day. **The single item blocking Tiers C, D and E together** — there is no process in this tree that hosts `multi_raft` and accepts client traffic, so every performance row ever produced is Tier A or B and `.kiro/specs/multi-raft-performance/`'s like-for-like comparison table is empty by construction (Requirement 3.3 forbids such a claim below Tier C). `cmd/chaos_node` is the nearest precedent and not a substitute: single-group, no sharding, no key routing, and its HTTP surface is a control plane rather than a data path. Settles two of that spec's Appendix B open questions — **yes**, the host belongs in `cmd/`; and the load driver gets **its own process**, the more expensive answer chosen deliberately because an in-process driver makes the host's CPU and the client's indistinguishable in every number, which is the confound these tiers exist to remove. Three binaries' worth of work of which the client-facing data path, not the host, is the larger half. The architectural constraint that decides whether any of it is worth trusting is task 1: the key sampler, value construction, command mix, read-kind taxonomy, loop scheduling and statistics must be **shared** with `tests/multi_raft_kv_workload.hpp` so that only the *submit* step differs between tiers — a second workload implementation turns every cross-tier delta into a comparison of two workloads. Task 5 enforces it by running one row both ways at Tier B and asserting they agree, before Tier C is claimed. Not-leader responses are returned and never forwarded, so routing cost stays measurable. **Does not unblock Tier D**, which additionally needs `durable-append-barrier`. **All ten tasks closed August 31.** The seam is `workload_target` in the harness: five members of which only `submit_write`/`submit_read` differ between tiers, with `run_put_workload`/`run_read_workload`/`preload_keys` kept as thin adapters so the CI suite, the report generator and every row definition compile unchanged. Task 5 is the one that decides whether any of it is trustworthy, and it asserts **the thing that can agree** — a recording wrapper captures every `(key, command)` pair each path submits and the two sequences must match exactly — while *recording* rather than asserting throughput, because the two paths differ by an HTTP round trip by construction and an equality assertion on that would be either vacuous or flaky. Measured at Tier B over beast: in-process 1200.97 ops/sec at a 2902 µs p50 against the data path's 1124.85 at 2800 µs, 6% and 3.5% apart, 64 of 64 both ways. **Tier C is real and stable: 1530.2 ops/sec, 6.1% spread, verdict `stable`, p50 2160 µs, zero elections in all five windows** — three host processes, four pre-split shards, four in flight, on four cores; `publishable_as_like_for_like` is no longer constant `false`, and its comment records that Tier C licenses a no-fsync claim against a no-fsync number and nothing more. **Two findings came out of the tier that could not have come out of any earlier one.** First: `cpp-httplib` leaves `CPPHTTPLIB_TCP_NODELAY` **false**, so Nagle meets the peer's delayed-ACK timer — the same cluster and workload measured **14.6 ops/sec at a 252 ms p50 over httplib against 1397.1 at 2.4 ms over beast**, a 96x gap, and the inter-node probe read 41 ms of RTT on *loopback* before the flag was set on this spec's own sockets. `include/raft/http_transport_impl.hpp` was deliberately left alone: it carries Raft RPCs and is a swept axis, so changing it would silently move every Tier B httplib row this project has published, and that is a decision for `multi-raft-performance` to make explicitly. Second: **the data path's server thread pool caps client concurrency**, because a handler blocks for the whole commit — at sixteen in flight with cpp-httplib's default pool the row goes bimodal 75/1387 at a 1622% spread with **zero elections in any window**, so the cause is queueing and not consensus; `--data-threads 32` turns the same configuration into 1155–1397 at 13.9%. The election probe (`/terms`, differenced around the window) earned its place by refuting the obvious hypothesis on its first run. **Tier E rows were taken and are not claimed as publishable**: three rootless-Podman containers with the driver outside every one of them gave 335.4 ops/sec at an 11.8% spread, zero elections, 200 of 200 — over the 10% bar, on a machine that was building at the time. It is also **not N machines**; containers on one host share a kernel, a scheduler and a memory bus, and the row says so. CLAUDE.md's "must work under both runtimes" is verified under **both networking models available here** — rootless Podman (slirp4netns publishing, aardvark-dns) and **rootful** Podman (netavark bridge, publishing through the host's real netfilter rules), the second being architecturally the same shape as Docker's rootful bridge with embedded DNS, which is the runtime CLAUDE.md names as CI's default. Three containers healthy and every group led under both. Docker's own **engine** and its `docker compose` implementation are still not installed here and remain CI's to settle. **Running it rootful found a defect the rootless run had hidden**: Podman defaults to the OCI image format, which has no healthcheck field, so it warns and hands back a working image with no health check — and since the compose stack's readiness gate *is* that check, the stack came up `running`, never `healthy`, and nothing reported an error. `scripts/build-tier-e-image.sh` now passes `--format docker` for Podman (Docker's builder emits that format anyway and does not take the flag) and then **verifies the check survived**, refusing to hand over an image that would fail silently |
| `multi-machine-placement` | **10/10** | Requirements, design and tasks written August 31, 2026; implemented September 1, 2026. **The one thing Tier E exists to introduce — a real network between the nodes — now exists in a row.** `scripts/perf-cloud/run-aws-shape-2.sh` puts three `multi_raft_node` hosts and one `multi_raft_bench` driver on four `c5.2xlarge` instances, and the sweep covers a cluster placement group, one availability zone and three. Headline: **1037.9 ops/sec single-AZ and 775.0 cross-AZ, both stable over 11 windows with zero elections**, against **1175.4** for the same binaries and workload with all four processes on one instance — so a network costs 11.7% single-AZ and 34% across zones. ~~**Task 11's response-driven-pacing hypothesis was tested rather than fitted and survived**: reading p50 against measured RTT gives 4.39 round trips per operation at one AZ and 4.18 at three, two independent placements agreeing across a 3.5x difference in round trip.~~ **Withdrawn September 3**: the reading used the Tier C arm as a zero-RTT origin, and on uniform c6i.2xlarge hardware Tier E is *faster* than its own Tier C arm (CPU sharing outweighs a 194 µs network); and a repeat of the single-AZ row moved p50 by twice the cross-AZ delta the slope was read from. Untested, not refuted. **Two of the spec's own assumptions did not survive.** Requirement 4.5 says a row within an order of magnitude of loopback is container-shaped; three machines in three availability zones measure 9.20x their own loopback and so trip a test that is supposed to detect containers — the ratio is a good instrument (loopback came back 51–69 µs across six provisionings) and the constant is wrong, and the 0.7–0.9 ms the threshold was inferred from was never a network figure but a slow machine. Requirement 2.4's 'hold every other value identical' is **not achievable on EC2**: `c5.2xlarge` drew a mix of Xeon 8124M and 8275CL varying between runs and within a run, and a Raft commit waits on a majority, so a mixed cluster is gated by its slowest member — the provenance capture caught it, nothing else would have. Consequently the cross-AZ row is a finding and **cluster-group versus single-AZ is not established**: three identical cluster runs returned 120/222/126 µs and 891.5/989.6/1049.9 ops/sec, one of them UNSTABLE and excluded. Also delivered: `aws_ec2_peer_discovery` (Requirement 5.2 of `multi-raft-host-binary`, which that spec recorded as not delivered) with `--discovery ec2-tag` on the host, demonstrated forming a cluster with **no static peer list anywhere**; and the leak audit tested in the failing direction for the first time, which found that `perf-cloud.json` granted `DescribePlacementGroups` but not `CreatePlacementGroup` — the same anticipatory gap the audit check itself had. Seven live provisionings, every one torn down, every audit clean, ~$1.40 against a $2 pre-registration. **The like-for-like table is no longer empty**, for the first time in this project's history (and the row was observed a second time on September 3, on c6i.2xlarge: 1724.8 ops/sec at p50 576.0 µs, so the pairing is now the range 43–59% of etcd's rate): a Tier E `read-local` row at 1 group, 256 B values and 1 operation in flight — **1261.2 ops/sec, p50 765.4 µs, p99 1150.9 µs, stable over 11 windows** — pairs lawfully with etcd 3.2.0's serializable read (2,909 QPS, 0.3 ms mean), matched on tier, durability (not applicable to a read and *stated* so on both sides), Raft group count, payload size and client concurrency. 43.4% of etcd's rate at 2.55x the latency, which at one client are the same fact. Six of the seven metrics still have no admissible pair and say so. ~~**Tier D remains unrun**~~ Run September 3 (see `multi-raft-performance` task 19). **The same day reproduced refutation 2 at a size that empties the sweep**: the single-AZ row repeated with everything identical returned 573.0 ops/sec against 1037.9, both "stable", hosts 8124M/8275CL/8124M, and even the Tier C arm on a same-model driver moved 17%; no c5 placement delta is smaller than that swing, so none is a finding. Clark's call: `c5.2xlarge` is retired from Shape 2 for `c6i.2xlarge`, which drew four identical 8375C in two provisionings out of two and returned 1461.0 ops/sec single-AZ (Tier C arm 1224.7). The placement sweep has to be retaken there, repeated, before it says anything about placement. |
| `redis-compatible-kv` | **14/14** | Requirements, design and tasks written August 28, 2026; implemented September 2–3, 2026. A minimal RESP2/RESP3 server over `multi_raft` scoped to exactly the command closure sccache's `redis` backend puts on the wire (read from sccache, OpenDAL and redis-rs 1.2, not from the Redis manual), motivated by the gap ccache cannot fill: ccache has no rustc backend. Six headers (`resp_protocol`, `redis_kv_commands`, `redis_kv_state_machine`, `redis_acl`, `redis_gateway` and its impl), the `redis_gateway_node` daemon, five unit/integration binaries and one container scenario binary, all behind `CONFIG_REDIS_GATEWAY` — the ON/OFF configure diff is exactly the ten feature-owned targets and `vcpkg.json` is untouched. **The acceptance evidence is real sccache 0.10.0, not a mock**: `make docker-sccache-e2e-tests` runs the upstream binary in a container against the three-node cluster (rootless Podman here; nothing in the compose file is Docker-specific) and asserts on `sccache --show-stats` — miss then hit, `SETEX` under `SCCACHE_REDIS_EXPIRATION`, both builds green with every gateway stopped, and the `read_only` user building green with `cache_write_errors` non-zero while hitting what `read_write` stored. Two findings that shape the operator doc (`doc/redis-gateway.md`): sccache's startup storage probe turns a failed *read* into `Server startup failed` for every subsequent compile, so a CI job has to gate `RUSTC_WRAPPER` on `sccache --start-server` succeeding for the cache to be an accelerant rather than a build dependency (Requirement 17.2 is a property of the job, not only of the server); and sccache 0.10 refuses to cache `bin` crate types, so a crate has one cache key and the runner salts its library source to force a miss on demand. Serializer measurement replaced the design's estimate: an 8 MiB value is 1.333× under JSON and 158 ms of leader CPU per follower, 1.0000× and 5 ms under CBOR, so the daemon defaults to CBOR. Adopting sccache in this repository's own build remains deliberately *not* part of the spec. |
| `elastic-shard-capacity` | **17/17** | Moved from "Not Started" October 4, 2026, where it sat as 0/17 after it had landed (PR #382). Cloud-agnostic capacity elasticity: host composition, a `capacity_policy` concept, and the split between the capacity gate and host accounting in `multi_raft.hpp`. |
| `alibaba-cloud-services` | **12/12** (task 4 closed by descope) | **Closed October 2, 2026, by the per-task audit the note below asked for.** Each box was ticked against its own Verify line; the evidence is tabled at the top of the spec's `tasks.md`, and spike-notes Findings 11-13 close spike items 0.3 and 0.5 and record the CI runs (scheduled [36426191450](https://github.com/bit63-org/kythira/actions/runs/36426191450): both bundles green, leak audit clean). The audit was not a formality: task 3's "NodeId max+1 incl. boundary" case had never been written, and the boundary was broken — a `"-1"` tag wrapped every later NodeId to 0. Fixed in the same change. What stays documentation-deep, on purpose: `DescribeScalingInstances` past one page. **The September 12 note, kept as written:** **Added to this table September 12, 2026 — it had a row in neither table**, while `doc/TODO.md` said two contradictory things about it: the Current Status bullet called it "wave 1 with its vendor-fact spike open", and the Cloud Provider Support list marked it `[x]` complete. The `[x]` is the closer of the two. **What the tree actually holds**, checked rather than inferred: `alibaba_client_config`, `alibaba_http_client`, `alibaba_signing`, `alibaba_oss_client`, **`alibaba_ess_quorum_manager` at 1,049 lines** and `alibaba_oss_persistence` — the last two landed as `5fd8f14`, which is on `main` and is exactly tasks 3 and 5, both of which the spec still shows unchecked. Also present and wired: `alibaba_mock_server.hpp`, unit/mock/real test tiers for signing, the HTTP client, the OSS client, persistence and the quorum manager, `docker/alibaba_quorum_manager/`, `scripts/ci-cloud-credentials/alibaba/`, and 70 references in `real-cloud-tests.yml`. **Seven alibaba tests are registered CTest entries in a configured tree**, which is the evidence that these are built rather than merely present — file existence on its own is not, and this file has been wrong that way before. So tasks 6 through 9 look done too. **What is genuinely outstanding is small and mostly not ours**: spike sub-items **0.2, 0.3 and 0.5** (the V4/OSS canonical form, `ModifyScalingGroup` semantics, and the `AssumeRoleWithOIDC` request shape — 0.1 and 0.4 are CONFIRMED in `spike-notes.md`), task **10**, which is marked `[operator]` and needs a real Alibaba Cloud account provisioned by a human, and task **11**, live verification, which task 10 blocks. **The task count above is deliberately the spec's own, not a corrected one.** Ticking six boxes on the strength of "the files exist and build" is the move this repo's Known Follow-ups exist to warn about — a per-task pass against each acceptance criterion is owed, by someone who can check them, and until that happens the honest thing is to record that the checklist and the tree disagree rather than to pick a number. |
| `oci-build-cache` | **14/14** | **Closed October 9, 2026, by task 11's full-month audit.** **Both build caches are live on `main` and verified** (run [34296062792](https://github.com/bit63-org/kythira/actions/runs/34296062792), 15/15 green, September 9, 2026). vcpkg archives via `x-aws` and this project's compiles via sccache now live in one OCI bucket reached through the S3 Compatibility API. Measured, with an unmodified control leg to anchor it: dependency installs **69–163 min → 4–7 min** with zero ports built from source; `gcp-sdk-build` **163.4 → 6.5 min**; the `Full suite (stdexec)` Build **170.3 → 4.1 min** at a **100% hit rate over 561 translation units**; every Requirement 6 threshold met by an order of magnitude. Requirement 1.3's two open questions are answered **yes** — across 3,856 compiles spanning Release, ThreadSanitizer and coverage builds there is not one non-cacheable call, so neither `kythira_test_pch` nor `-fprofile-instr-generate` defeats the cache, and Requirement 5.1's escape hatch for legs under 50% cacheable has no candidates. **Two premises in the spec did not survive contact and are corrected in it.** First, `x-gha` — the backend every workflow was asking for — had already been removed by vcpkg, so those jobs had no binary cache at all rather than a degraded one. Second, and more important for how this is described: moving the compiler cache out **did not relieve the 10 GB ceiling**. ccache was 0.60 GiB in total, not the 'eight families at 2 GB each' assumed, and 94% of the ceiling is the `vcpkg_installed/` tree caches that Requirement 3.3 deliberately keeps. What changed is that **eviction stopped mattering** — a tree-cache miss cost 69–163 minutes of rebuilding and now costs a 4–7 minute download. That is a better outcome than the one argued for, and a different one. **Every Requirement 6 threshold is met on the second consecutive `main` push** (run [34353211972](https://github.com/bit63-org/kythira/actions/runs/34353211972), 15/15 green): `build-and-test` Builds of **2.23–4.05 min** against a 15-minute ceiling and 17–26 cold, the stdexec leg at **4.01 against 45** and 170.3 cold, hit rates of **99.82–100%**, and **zero non-cacheable calls in 4,494 requests**. Nothing needed investigating and no threshold was moved. **The negative-path verification found the one thing that was genuinely broken**, which is the argument for doing it: a job pointed at a wrong endpoint built *red* rather than degrading to no compiler cache, violating Requirement 3.5. sccache validates its storage backend lazily — on the first request — so neither subcommand the guard used could distinguish a healthy server that was already listening from a dead one, and it chose sccache over a dead one; every compile then exited 2 and ninja stopped one second in. Fixed in [PR #326](https://github.com/bit63-org/kythira/pull/326) by deciding with a probe compile, in one script replacing a guard that had been duplicated verbatim at twelve sites. Storage measured at ~9.2 GB against the $0.50/month pre-registration (of which 2.04 GB is a throwaway measurement prefix that ages out; nobody holds `OBJECT_DELETE`, by design). **The negative-path verification took two attempts and found a second violation the first fix could not have caught**: `RUSTC_WRAPPER` was exported before the vcpkg install, where the lakers port's cargo build uses it and where no per-job guard can reach, so a dead backend would have failed rustc and taken the install with it ([PR #328](https://github.com/bit63-org/kythira/pull/328)). Neither violation had ever fired, because the `vcpkg_installed/` tree cache had been hitting on every run and a hit skips the install entirely. The re-run is **15/15 green** (run [34358385332](https://github.com/bit63-org/kythira/actions/runs/34358385332)) with 117 ports built from source, and it is also the first *controlled* measurement of what the vcpkg cache is worth — ten legs installing in **4.41–6.51 min** beside one at **95.01**, same commit, same L1 miss, the only variable being whether the cache was reachable. Every earlier figure for that ratio compared different runs on different days. A third defect turned up in `audit.sh`, which reported both credentials as "does not exist" while CI was authenticating with them: `try()` folded stderr into the captured value, so a diagnostic became an OCID ([PR #329](https://github.com/bit63-org/kythira/pull/329)). All three are the same shape — something that could not answer being read as an answer. **A fourth of that shape turned up on September 10, 2026, and it is the one that had held task 11 open**: `audit.sh` had been reporting "no Object Storage line yet this month" about a line that was there the whole time, because it asked the Usage API for an *ungrouped* total and then filtered it by `service` — a field that API populates only when asked to group. Same window, same credentials: ungrouped returns one row with `service` null, `--group-by service` returns six of which Object Storage is one. So **the month-to-date bill is readable and is $0.051963**, against the **$0.50/month** pre-registered — and the shape of it was not anticipated anywhere: **requests are 100% of the cost** (202,831 of them), while storage (0.902 GB-months) and egress (130.11 GB) both round to **zero** under the 10 GB always-free and 10 TB egress allowances. This bill scales with round trips, not bytes, so the 30-day lifecycle rule that bounds storage does not touch the only line that costs anything. Four checks were added to `test-audit.sh` and all four fail against the previous `audit.sh`; the stub had to be taught to model `--group-by` first, because it answered with a service-labelled row either way and so could not reproduce the bug — the same "a stub more permissive than the service it stands in for tests nothing" lesson task 9 already recorded. The rule now written at the site: **when a query comes back empty, say whether the QUERY failed or the SUBJECT is absent, and never let those print the same sentence.** **The full month is in, and it closed the spec on October 9, 2026**: September 9 to October 9 cost **$1.00** (93% requests) and carried **1.62 TB** of egress, inside the pre-registered 1–5 TB band and under both of Requirement 6.5's ceilings, at 2x the $0.50 estimate. October's first nine days carry 83% of it, a pace just under the 5 TB ceiling; see "Known Follow-ups". The cost cross-reference in `doc/sccache_dogfood_cost_estimate.md` is **done**, and it reports that document's central thesis — egress is the expensive part, and OCI's allowance zeroes it — as holding, while noting that the document prices a three-node `redis_gateway_node` deployment that was never built. **Two findings outlive the spec**: a leg that only ever passes on a `pull_request` can never warm its own cache, because PR runs hold the read-only key — a deadlock that caught the stdexec leg; and `multi_raft_scale_test`/`multi_raft_driver_agreement_test` will kill a 16 GiB runner on any genuinely cold build, sitting outside the `heavy_tu` pool built for exactly that, which the cache now hides rather than fixes. **That second finding has since been measured and fixed, and the two targets it names are not the culprits**: ninja's `[N/M]` on a non-smart-terminal is a *completion* index, so the two targets it named were the last to finish before the machine stopped rather than the ones that stopped it. The killers are `multi_raft_http_benchmark_test` and `multi_raft_performance_report`, which never completed at all in either killed job and which peak at **21,114 and 16,640 MiB** under stdexec — 36.9 GiB together, against a runner's 16 GiB plus the 24 GiB swapfile that leg adds. All four are now pooled — see "Known Follow-ups". **The October pace follow-up is closed (November 18, 2026)**: October came in at 2.76 TB and $3.74, inside both ceilings, but November breached the original $5 and 5 TB (about $6.80 and 8.5 TB projected) because CI runs doubled from November 10 and pull requests have written to the cache since November 6. Investigated per Requirement 6.5, the 30-day sccache expiry stays and the ceilings are now $10 and 10 TB a month; `audit.sh` now also warns about bucket prefixes no lifecycle rule covers (task 11, "November 18 reading"). |
| `ci-build-matrix-coverage` | **12/12** | **Closed October 12, 2026, by task 11's `main` run of `alt-coap-backends`.** All five jobs are on `main` and green there: `kconfig-check` (task 2), `no-folly` (tasks 6–7), `config-variants` (task 8), the six-shard `static-analysis` clang-tidy gate (tasks 9–10, after taking the tree from 873 findings to zero) and `alt-coap-backends` (tasks 4–5), which runs all 72 `coap_*` tests with cantcoap and libnyoci compiled in and is a required status check on `main` since October 12. Task 3 (`cmd/` in `FORMAT_SOURCES`/`TIDY_SOURCES`) is ticked, and task 1 is closed as superseded, since each configuration was measured as its job landed. `main` durations are in each job's `timeout-minutes` comment and task 11; `alt-coap-backends` runs in 3.5 min warm and 13.9 min after a wide header change. Running it found two build bugs, both fixed in #463: the cantcoap and libnyoci overlay ports were never registered, so neither vcpkg feature could be installed, and libnyoci's pkg-config paths broke `network_simulator`'s `install(EXPORT)`. |
| `cloud-composite-node-ids` | **10/10** | **Closed October 16, 2026.** Every cloud and Docker quorum manager defaults to its composite id (`<provider>:<scope>:<native>`; 3.4, 4.4), and `<std::uint64_t>` keeps numeric mode. Every transport (simulator, TCP, TLS-TCP, httplib, Beast, Proxygen, gRPC, libcoap, cantcoap, libnyoci) takes a `NodeId` (6); gRPC carries textual ids in `NodeIdValue` fields beside the uint64 ones, so mixed-version clusters interoperate. Textual peers authenticate by a `urn:kythira:node:<id>` URI SAN (7.1), and certificate serials are up to 20 octets end to end, with `serial_hex` on the revoke endpoints (7.2). `include/raft/self_node_id.hpp` reads a node's own id from the AWS, Alibaba, Azure, GCP or OCI metadata service, which the host binaries expose as `--node-id=metadata:<provider>` (8). **Breaking (10.3):** `KYTHIRA_NODE_ID_KIND` defaults to `text`, with or without kconfiglib; a `.config` with `CONFIG_KYTHIRA_NODE_ID_NUMERIC=y` or `-DKYTHIRA_NODE_ID_KIND=numeric` keeps numeric. The builds that stay numeric pin the override visibly: the `ca_cluster_node` Dockerfile (so its ECS tasks and AMI) and the container-test and arm64 smoke-test workflows, whose `quorum-healing-tests` and `docker-elastic-capacity-tests` model numeric clusters. CI builds the numeric binaries in Config Variants. Not yet run against text binaries: the Docker scenario suites. Open design question: the HTTP transports still bind TLS to the dialled host's DNS/IP SAN, not to the node id. |
| `acm-pca-ephemeral-ca` | **7/7** | **Closed October 16, 2026.** Written October 3, 2026. `aws_acm_pca_provider_real_test` creates and deletes its own two ACM Private CAs per run (`ephemeral_acm_pca`, `RealCaFixture`) with `KYTHIRA_ACM_PCA_REAL_TESTS=1`, and Real Cloud Tests runs it plus `scripts/aws-acm-pca-leaks.sh audit` behind `REAL_CLOUD_TESTS_AWS_ACM_PCA_ENABLED`. Actions and local runs both measured $0.232, the IAM bundle passed `simulate-custom-policy`, and billing confirmed roots are charged as certificates and deleted CAs stop accruing (October 16). The deliberate-leak check passed the same day: a SIGKILL'd run left one tagged CA, `audit` named it, `sweep` deleted it, and the next `audit` was clean. |
| `tcp-rpc-server-hardening` | **6/6** | **Closed October 16, 2026.** Tasks 1-5, 6.2 and 6.3 landed in PR #423: `MSG_NOSIGNAL` writes, incremental 1 MiB frame reads, and `include/raft/tcp_connection_tracker.hpp` (bounded, deadlined and drained connections) on the TCP, TLS and gossip servers, with all four suites in the ThreadSanitizer job. Task 6.1 closed with a local AddressSanitizer/UBSan run of the four suites and a green Container Scenario Tests run under Docker and rootless Podman ([38937810252](https://github.com/bit63-org/kythira/actions/runs/38937810252)). The UBSan run found a real bug in `bounded_resolver.hpp`: a peer learned from an incoming RPC before its name ever resolved was never looked up in DNS, because `now() - time_point::min()` overflowed. Fixed in the same change. |
| `http-coap-pre-vote-timeout-now` | **9/9** | **Closed October 17, 2026.** RequestPreVote and TimeoutNow on the three HTTP transports, RequestPreVote on the three CoAP backends, and a core `rpc_not_implemented` fallback so elections keep working mid-upgrade landed in PR #460. Task 6.3 closed with the elastic-capacity Docker scenario, which now asserts that a move off a leader transfers leadership instead of being skipped as unsupported or retargeted, and that every shard ends with exactly three voters; it passed under Docker and rootless Podman in Container Scenario Tests run [38996213264](https://github.com/bit63-org/kythira/actions/runs/38996213264). |
| `coap-transport-multi-raft` | **14/14** | **Closed October 17, 2026.** Phases 1-4 and 6 landed in PR #385; tasks 9-11 (per-group OSCORE contexts on the libcoap backend) and 13 (Multi-Raft over CoAP end to end under per-group OSCORE) landed October 15, 2026, from draft PR #453. Task 7 (`TimeoutNow` on libnyoci and cantcoap) closed once both backends passed the same end-to-end check as libcoap: `coap_cantcoap_raft_node_test` and `coap_libnyoci_raft_node_test` run three `node<Types>` over each backend in the `alt-coap-backends` job and assert an election, a replicated commit and a TimeoutNow transfer to the named node in one term bump. |
| `aws-asg-real-cloud-tests` | **12/12** | Moved from "Not Started" October 23, 2026, where it sat as 0/12 for eighteen days after it had landed. PR #381 (merged October 3) carries tasks 2-12; the first real run passed all 9 cases after one fix to `decommission_node`'s idempotency, and the CI `aws-asg` job passed 9/9 on x64 (job 111374315611, October 5, about $0.003, audit and sweep clean). Task 1's probe answers (ELB health checks with no load balancer; egress without a public IP) are recorded at the top of its `tasks.md`. |
| `coap-client-event-driven-io` | **9/9** | Moved from "Partially Implemented" October 23, 2026, where it read 0/8 with draft PR #392 named. The readiness wait and wake fd replaced the libcoap client's `coap_io_process(NO_WAIT)` plus 5 ms sleep in #392; tasks 7-8 and a ninth task found by task 7 (run response completions off the I/O thread and outside `_mutex`) landed in PR #542 on October 14, 2026. |
| `group-scale-up-rollback` | **10/10** | Moved from "Partially Implemented" October 23, 2026 (it read 8/10). All five group managers undo a timed-out scale-up by removing the instance they launched, by id. Task 9's real-cloud timeout cases passed on VMSS, MIG and ASG (run 37801934552 for ASG, x64 and arm64), and the first real ASG run (37475165001) showed the terminate refused for as long as a launch lifecycle hook holds the instance. Task 10's provider READMEs and spec cross-references are on `main`. |
| `object-backup-oci-oss-credentials` | **9/9** | Moved from "Partially Implemented" October 23, 2026 (it read 8/9). `raft_object_backup` takes OCI and Alibaba OSS credentials from the environment; tasks 1-8 landed October 3 (#457), and task 9, the live check, passed October 8 in Real Cloud Tests (#483), since the cloud sandbox has no OCI or Alibaba credentials. |
| `aws-quorum-manager` | **8/8** | Moved from "Partially Implemented" October 23, 2026 (it read 7/8). Task 8, the real-EC2 `process_crash_triggers_replacement` with leader-driven liveness, passed on x64 and arm64 on October 21, 2026 (Real Cloud Tests run 39586759184, about $0.002 of EC2 time per architecture): the leader launched the replacement in a surviving AZ, terminated the killed node, and the replacement caught up. October 23's EC2 id-claim finding (ClientToken idempotency is zonal) is under Known Follow-ups. |
| `http-server-request-limits` | **8/8** | Moved from "Partially Implemented" October 23, 2026, where it already read 8/8. One shared `connection_gate` enforcing `max_concurrent_connections` on all three HTTP servers, plus `max_request_body_size` (413) on Proxygen, merged in PR #452. |
| `object-store-group-commit` | **4/4** | Moved from "Partially Implemented" October 23, 2026, where it already read 4/4. Written and built October 21, 2026, from the object-store-batched-layout spec's open question 1. Leader group commit for the object-store engine: `node` already coalesces concurrent `submit_command` calls through the durability barrier, but the object-store engine is not a `barriered_persistence_engine`, so each command is one synchronous PUT and the cluster commits at about `1 / p50(PUT)`. Opt-in `write_behind` stages appends and flushes them at the barrier as one `append_log_entries` run (one segment under `log_layout::segmented`). Adds `durability_class::synchronous` so the default keeps today's requests and locking. One `node` change: a follower run on a synchronous engine stays one bulk call. Measured on the mock: 24 concurrent commands, 2 leader log PUTs. On the five real providers (October 22, 2026, object-store-batched-layout task 10) 16 submitters gave `B` of 2.5-4 and 2.2-4.5x the synchronous commit rate, at about 3x the median commit latency and a 2-4.5x lower p99. Part of open-tasks item 15. |
| `object-backup-s3-endpoint` | **7/7** | Written October 22, 2026; built October 23 (PR #609). `raft_object_backup --provider s3` takes `--region` and `--endpoint`; `AWS_ENDPOINT_URL`, which CI points at Oracle's build cache, stays unread and now draws a warning when set. Found on the way: the S3 provider crashed on every run because it never called `Aws::InitAPI`. LocalStack 4.14 honours `If-None-Match` and `If-Match`, so CI now runs a create, list, verify and restore-clone cycle against it. |
| `multi-raft-node-s3-persistence` | **10/10** | Written October 22, 2026 (PR #602); built October 23 (PR #612). `multi_raft_node --persistence s3` keeps every group's Raft state in a bucket, one prefix per host, with conditional-write fencing on by default and the object-store engine's combined hard state, segmented log and write-behind group commit behind flags; `/describe` reports the layout and flush counts. The fencing owner is `<node>@<own raft URL>` rather than the bare node id, because the engine treats an equal owner as a restart and a bare id could not refuse a duplicate host. A three-host process test on the mock and a LocalStack restart cycle in CI cover it; group commit batched 4.3 commands per leader log PUT locally against 1.0 for the baseline. |
| `disk-backed-build-cache` | **13/13** | **Closed November 5, 2026.** Written October 15, 2026; built November 1-5 (PRs #650, #653, #655, #657, #659, #671, #682, #689, #692, #695). The Redis gateway's disk mode keeps values in a per-node, content-addressed chunk store with pack files, the index in RAM, binary file-backed Raft state and index-only snapshots; replicas fetch missing chunks from peers. An HTTP front end serves GET, HEAD, PUT and the WebDAV subset sccache 0.17 actually sends, so sccache (WebDAV) and vcpkg (`http` source) share one cluster of minimal containers (`services/redis/docker/cache-cluster/`), with chaos scenarios green under Docker and rootless Podman. Task 11 built the full tree through it on GitHub-hosted runners: warm builds at 0.94-0.96x the OCI cache's time, 99.87-100% hits, 3-5.5 ms per hit against 135-191 ms. Task 9's large uploads found three Raft and gateway faults (no AppendEntries byte limit, file mode evicting at the RAM limit, lagging followers flooded), fixed there. tasks.md task 13 sets each design assumption against what was measured. The Boost-backend pre-vote crash seen during the spec (a failed connect freed the connection's executor mid-chain) was fixed on November 10, 2026 in PR #759; the `Future<void>` `via()` overload got the same executor pin, with regression tests, on November 17, 2026. The clang++-18 unit whose cache key was unstable was the tests' precompiled header, whose key carried header mtimes; fixed November 17, 2026 (PR #827). `redis_gateway_disk_store_integration_test`'s retry rescues (15 in 52 runs to November 9) are fixed: see "Disk mode applies under the node mutex" below. |
| `persistent-state-machine` | **9/9** | Moved from "Partially Implemented" November 10, 2026 (it read 8/9). Written November 2, 2026 (PR #670). State machines whose state lives in a per-node key-value engine and is never serialized whole. Task 1 done November 4, 2026: the `kv_engine`, `persistent_state_machine` and `persistent_splittable_state_machine` concepts and `snapshot_manifest` (`include/raft/persistent_state_machine.hpp`), `memory_kv_engine` with a held-back durable sequence, and the engine conformance suite (`tests/kv_engine_conformance.hpp`). Task 2 done the same day: `persistent_kv_state_machine` (in the Redis module, `services/redis/include/kythira/redis/persistent_kv_state_machine.hpp`) runs the Redis gateway's command set on the engine, one batch per apply with the applied index, and matches `redis_kv_state_machine` on random workloads. Task 3 done November 9, 2026: `node<Types>` runs a persistent state machine. It restarts at the engine's applied index without reloading state, saves metadata-only snapshots, and compacts only through the durable applied index. Compaction was off by default until file-install-snapshot task 7 turned it on, and object-store persistence engines are refused at compile time. Task 4 done the same day: `multi_raft` splits a persistent group with `split_at` and merges with `adopt`, so neither copies a key; groups open on their range of `multi_raft_config::state_engine`, and the split, merge and crash-consistency suites run over both kinds. Task 5 written November 9, 2026: `rocksdb_kv_engine` (Kconfig `ENGINE_ROCKSDB`, vcpkg feature `rocksdb`, both default off) passes the shared conformance suite and runs in the Ion Serializer Build job; closed November 10, 2026 with the build-time delta Requirement 7.5 asks for: the vcpkg `rocksdb` port builds in 8.5 minutes on a cold Ion job (once per vcpkg cache key; later runs restore it), and Kythira's two RocksDB translation units add about 22 s of compile. Task 6 done the same day: `transactional_state_machine` over a persistent state machine (the new `persistent_staged_state_machine` concept: `stage`, `commit_staged`, `discard_staged`) keeps its intents, records and settled entries in the `txn` column family, one value per key, in the batch that carries the inner writes and the applied index. The maps stay in memory as a cache that `open`, `ingest` and `adopt` read back, so restart reads the transaction state held but never the data; the deadline index of the design is not needed while the resolver scans that cache. Versioned (`mvcc::on`) persistent hosts are refused at compile time. The bank workload also runs as `multi_raft_txn_bank_persistent_test`. Task 7 done the same day: `redis_gateway_node` built with `CONFIG_REDIS_GATEWAY_ENGINE=y` (needs `ENGINE_ROCKSDB`) accepts `KYTHIRA_CACHE_PERSISTENCE=engine`: values in `<data dir>/engine`, Raft logs in `raft/<group>`, transfers staged in `snapshots/`, with the file mode's disk budget and free-space floors; the gateway's integration suite also runs over the persistent machine. Task 8 done the same day: fault points before the engine sync and between the snapshot and the log truncation, with kill tests that find no lost or repeated entry, and a docker-chaos scenario (`docker-engine-chaos-tests`, `redis-module.yml`'s `engine-containers` job, Docker and rootless Podman) that SIGKILLs gateway replicas on engine storage under load, one, two and all three at a time, and holds the history to the linearizability checker. The scenario found that `persistent_kv_state_machine` had no `sync_durable()`, so on RocksDB a gateway never compacted its log; fixed. Task 9 done the same day: the performance report's `persistence` axis compares the gateway's state machine in RAM, on `memory_kv_engine` and on RocksDB, every arm over the same fsynced log. A 10 GB RocksDB group restarted in 0.92-1.02 s with a 303 MiB peak RSS; the in-memory machine took 8.6 s at 2 GiB and ran out of memory at 4 GiB on a 15 GiB VM; writes ran at the same rate on every arm. The run found RocksDB's default WAL limit made the first restart after a load replay about 1 GiB; the engine now caps it at 256 MiB. Results and limits are in `doc/persistent_state_machines.md`. All nine tasks merged with PR #746 on November 10, 2026. Interleaved with `file-install-snapshot` (8/8). |
| `file-install-snapshot` | **8/8** | Moved from "Partially Implemented" November 10, 2026, where it already read 8/8. Written November 2, 2026 (PR #670). Sends a persistent state machine's checkpoint files to a follower as a manifest plus offset-addressed chunks, instead of one in-memory buffer. Task 1 done November 4, 2026: InstallSnapshot request `format` and `manifest` and response `bytes_received` and `reject_reason` in `types.hpp`, carried by the JSON, CBOR, Ion and protobuf serializers and the gRPC conversion (new field numbers in both `.proto` files). Every encoding writes the fields only when set, so format-0 traffic is unchanged on the wire and older decoders still accept it; decoders cap the manifest at 1 MiB. Shared cases in `tests/install_snapshot_wire_extension_cases.hpp`. Task 3 done the same day: `snapshot_stream_reader` and `snapshot_stream_writer` (`include/raft/snapshot_stream.hpp`) map the stream offset onto checkpoint files, with staging, per-file fsync and SHA-256, the disk check and reopen. Task 2 done the same day: every transport already carried the fields through its serializer, so it is a format-1 multi-chunk test per transport (`tests/format1_snapshot_transfer.hpp`) plus the size review, which raised CoAP's default `max_request_size` from 64 KiB to 4 MiB so a default chunk fits. Task 4 done November 9, 2026: a persistent follower stages a format-1 transfer in `raft_configuration::_snapshot_staging_directory`, ingests it on `done` and saves a metadata-only snapshot; it abandons an older transfer for a newer one, deletes leftovers at start, and answers every refusal with a reason code (format 0's too). Task 5 done the same day: a persistent leader streams a checkpoint of its engine to a follower behind its log, from `checkpoint_registry`, which shares one checkpoint per (index, term), keeps an unused one for `_snapshot_checkpoint_max_unused_age`, and drops them on stepping down. Task 6 done the same day: a retried transfer resumes from the follower's `bytes_received` for the same checkpoint, and `raft_configuration::_snapshot_pacer` paces snapshot bytes node-wide (default unlimited); `start()` now applies `_install_snapshot_retry_policy`, which nothing read before (the other configured retry policies still are not). Task 7 done the same day: compaction is on by default for persistent groups, `_persistent_sync_lag_entries` defaults to 1 so an engine that syncs only when asked (RocksDB) still lets the log compact, and the node suite also runs on RocksDB, including a 1 GB catch-up by format-1 snapshot whose resident-set growth stays under 64 MB. Task 8 done the same day: fault points for a corrupt chunk, a failed fsync and a crash after ingest, follower-restart and leader-change tests, `doc/persistent_state_machines.md`, and the docker-chaos case in which a lagging gateway replica is cut off and SIGKILLed in the middle of a paced format-1 transfer (`KYTHIRA_CACHE_SNAPSHOT_BYTES_PER_SEC`) and still finishes an install. **Spec complete.** |
| `iam-compatible-auth` | **26/26** | **Closed November 10, 2026.** Written November 2, 2026, at Clark's request; built November 3-10 (PRs #738, #744, #758, #761 and the earlier task PRs). The Kythira CA is an OIDC issuer whose tokens are exchanged for AWS, GCP, Azure, Alibaba and OCI credentials with no stored cloud keys (real-cloud run passed on all five, November 6). `services/iam/` (behind `CONFIG_IAM`) serves the AWS IAM and STS Query APIs from the `iam_node` Raft group: users, groups, roles, instance profiles, managed and inline policies, boundaries, OIDC providers, tags, policy simulation, and every STS action but AssumeRoleWithSAML and AssumeRoot. One evaluator, checked by a 498-case corpus, decides every request, and front ends embed read replicas that fail closed when stale; the Redis gateway accepts ElastiCache-style IAM tokens. The conformance job (`iam-module.yml`, Docker and rootless Podman) drives it with boto3, the AWS CLI v2 credential providers and Terraform. Against real AWS: the Terraform provider's 53 IAM calls were recorded and are all implemented (`services/iam/tests/terraform_calls.txt`), and AWS's policy simulator agreed on 71 of 73 corpus cases; real S3 requests showed the simulator, not the evaluator, wrong on the other two. Requirement 14.3 was amended to AWS's error codes. Guide: `doc/iam.md`. |
| `clang-tidy-result-cache` | **9/9** | Written November 6, 2026, at Clark's request, and put at the top of the priority list the same day. The slowest clang-tidy shard is the critical path of every CI run: green `main` runs took 62-71 minutes on November 5 while every other job finished by minute 29-40, and the six shards are about 60% of all x64 runner time. Two changes. A cache of clean results only, keyed on the raw bytes of every file a translation unit reads (so a removed `NOLINT` changes the key), its compile command and clang-tidy's version and effective config, stored under `clang-tidy/` in the OCI build-cache bucket: `main` writes, pull requests read, fork pull requests run uncached, and every backend error falls back to analysing. And cost-weighted shards (longest-processing-time-first over `configs/tidy-file-costs.txt`) in place of round robin, which gave one shard 27 minutes and another 66 in the same run. Task 1 measures first over 20 `main` commits and gates the rest on zero false cleans and a warm median at most 30% of uncached; a weekly uncached audit keeps checking after adoption. Amended the same day so `main` and every same-repository pull request write (fork pull requests stay uncached), pull requests through the shared PR-only build-cache key. Task 1 met the gate on November 6: after a cold run, 14 replayed `main` commits hit a median 99.9% of TUs, warm work came to about 1.9% of the 3.5-hour uncached run, and on a PR commit with a real header finding all 660 hits re-analysed fresh were clean. It also found 22 TUs with no compile command that CI's clang-tidy has never analysed. Task 2 (#716, November 7) balances the shards by measured cost, but GitHub's runners differ by up to 1.8x in CPU speed, so shard times still range 28-56 minutes until the cache lands. Task 3 adds the key library and its tests, task 4 the driver (S3 and local backends, fail-open, stats), task 5 the `KYTHIRA_TIDY_CACHE` CMake knob (default off). Task 6 turned the cache on in CI on November 7: the first warm `main` run hit 760 of 760 TUs, each shard's clang-tidy took 12-22 s instead of up to 56 minutes, and the whole run took 21 minutes instead of 62-71. Task 7 adds the 30-day `clang-tidy/` lifecycle rule, applied to the live bucket by Clark on November 7. Task 8 adds the weekly uncached audit; its first run was clean. Task 9's docs are in `doc/ci_build_cache.md`. Complete November 14, 2026. Week one on `main` (49 green runs): clang-tidy step median 19 s per shard (p90 78 s), hit rate median 100% (min 87.6%), zero backend errors, zero false cleans in two uncached audits; median run 35.6 minutes, about half the November 5 baseline, with a p90 of 154 minutes that is runner queueing, not work. |
| `batched-durable-writes` | **6/6** | Moved from "Partially Implemented" November 19, 2026 (it read 5/6). Task 6 was closed by later specs' live runs, recorded in `doc/cloud_object_persistence.md`: a 100-entry follower run costs about one PUT (`object-store-batched-layout` task 10, October 22) and "Segment size" gives the p50 and max of a 100-entry AppendEntries run on all six provider and runner combinations (`object-store-segment-size-sweep`, OSS in run 40576544362, October 27). Earlier note: Bulk log append and a combined term-and-vote write on the persistence seam, landed in `c087752`. Task 6, a live measurement against a real object store, is still open, and narrower than it was: the segmented layout's 100-entry segment, measured on all five providers on October 22, 2026 (`object-store-batched-layout` task 10), costs about one PUT, so a follower run under `log_layout::segmented` is measured. What no run has timed is the default `log_layout::per_entry` path this spec added, a run of N written as N concurrent PUTs at `append_concurrency`; `doc/cloud_object_persistence.md`'s 84 s for 10,000 entries on S3 is arithmetic from p50, not a reading. The moved-terms case of `raft_batched_durable_writes_test` that failed in bursts on the boost and stdexec full-suite legs stopped failing once `4884c34` (store a newer term when it is learned; keep a same-term vote) landed on main with the `f901874` diagnostics on 2026-10-06 ~10:55Z. Before that, 11 Full suite jobs across 7 of 14 runs failed it (5 of them 3/3); after it, no Full suite, Build & Test, No Folly or Coverage job in the 51 runs since (through `b7e7e01`) shows a failure or a retry of it, and it never failed locally (0/96 under 3x CPU oversubscription on the fix, 0/30 on `c087752`, 10 of them pinned to one busy core). The exact stall the old code hit was not reproduced; if the case fails again, the `f901874` dump names each node's live and stored term. |
| `mold-linker` | **9/9** | Moved from "Partially Implemented" November 19, 2026, where it already read 9/9. Earlier note: Moved from "Not Started" October 15, 2026. CI links with mold 2.30 (Ubuntu package) through `-DKYTHIRA_LINKER=mold`, and every linking job checks `.comment` afterwards (`scripts/check-linker.sh`). Task 1 measured it before adoption: mold could not link the clang++-18 legs at all against GCC-built vcpkg libraries (a VTT/COMDAT mismatch mold reports as an ODR violation), so every clang job now builds its vcpkg ports with clang (Requirement 9) and keys its tree on the compiler. On that basis summed link time fell **27.1%** on the clang++-18 x64 leg and **33.1%** on coverage, short of the 30% gate; Clark waived the gate on October 15 over lld (49.5%) and closing. Merged in PR #545; task 5's arm64-smoke and AWS real-cloud dispatches passed. Task 6 confirmed the post-merge `main`, scheduled real-cloud and container runs on October 19. Task 7, the two-week soak to November 2, found no linker-attributed failure: every failure in the window was a runner loss. Task 9 moved the CA Docker builder stages to mold in PR #673; both CA AMIs built with it and the CA real-cloud bundle passed on them. |
| `transport-multi-serializer` | **17/17** | Moved from "Partially Implemented" November 19, 2026, where it already read 17/17. Earlier note: Came **off** the "Not Started" table on August 6, 2026. The protocol-independent core is implemented and unit-tested: `media_type()` on the `rpc_serializer` concept and on all four shipped serializers (Task 1), the `serializer_registry` concept (2), `single_`/`multi_serializer_registry` in `include/raft/serializer_registry.hpp` (3), the tagged test serializer (4), both media-type exceptions (6), `parse_accept_header` in `include/raft/http_content_negotiation.hpp` (8), and 29 cases in `tests/serializer_registry_unit_test.cpp` (12). Later the same day: `transport_types` gained a checked `serializer_registry_type` (5) — across 8 production bundles and 16 test-local ones, since a hard concept requirement binds every model of it, not just the ones the task named — and CoAP got its media-type-keyed Content-Format table plus registry validation (7). Later still: HTTP content negotiation landed for both cpp-httplib and Beast (9, 10) — `Accept`/`Content-Type` on the wire, 415/406 rejection *before* the handler runs, a shared `peer_capability_cache`, and a `media_type` metrics dimension. August 7, 2026: CoAP's half of the wiring landed (11) — repeated `Accept` options, `Content-Format` on request and response, 4.15 before the handler runs and 4.06 before it runs too, the shared `peer_capability_cache`, and a `media_type` metrics dimension. That work also fixed a latent wire bug: every `Content-Format` option in the CoAP transport was written as the host-order bytes of a `uint16_t`, so CBOR's 60 went out as 15360. It never mattered while nothing *read* the option, which is exactly what negotiation changed. **Bookkeeping discrepancy resolved August 8, 2026: the checkboxes were stale, not the code.** Task 10a (Proxygen) read as not-started while all four subtasks were on `main` from PR #175. Each was re-verified against the tree before ticking, not taken from the task's own prose: the registry and capability-cache members (`proxygen_http_transport.hpp:467,473`), the media-type selection and both headers on *both* client send paths (`proxygen_http_transport_impl.hpp:837` and `:1038`), the response-`Content-Type` path where `_capability_cache.record` structurally follows a successful `decode_with` (`:932-961`, `:1104-1133`), `dispatch`'s threaded media type and `Accept` list with 415 and 406 both preceding the handler *and* the decode (`:1657`, `:1686`, `:1700`, `:1715`, `:1722`), and the `media_type` dimension on all seven metric emissions. `tests/proxygen_negotiation_integration_test.cpp` pins the behaviour in 10 cases. `tasks.md`'s own header now states the top-level count, because the miscount that produced this row's old "13/16" was reading 17 tasks as 16 — `10a` sits between 10 and 11 and is easy to skim past. What remains is the regression/interop/negative suites (13-16). August 8, 2026: the regression/interop/negative suites (13-16) landed for HTTP — `single_serializer_regression_test`, `multi_serializer_negotiation_property_test`, `multi_serializer_interop_test` and `negotiation_failure_test`, 18 cases over a shared rig that makes the negotiated media type *observable* by reading back the `media_type` metric dimension. That work produced two findings worth more than the tests: **a Requirement 7.3 interop violation** (a multi-serializer client cannot talk to a single-serializer peer that does not speak its default — see the entry below), and the measurement that **suppressing the client's `Accept` header entirely leaves every pre-existing HTTP suite green**, because all shipped bundles are single-serializer. The CoAP half of 15 and 16 followed the same day, as `coap_negotiation_failure_test` — 5 cases driving a real `coap_server` with a raw libcoap client, which is required rather than stylistic since `coap_client` only ever sends a `Content-Format` and `Accept` drawn from its own registry. Writing its 4.06 case to the requirement found a third defect and **fixed** it: **CoAP's 4.06 branch was unreachable**, so a peer that could read none of our formats got `2.05 Content` carrying a body it had just said it could not decode — see the entry below. All 17 top-level tasks are now ticked over both transports. One behaviour change to know about: a cpp-httplib peer POSTing without an explicit `Content-Type` now gets 415, because httplib labels such a request `text/plain`; node-to-node traffic is unaffected since both clients set the header. Note the old "0/27" denominator here did not match `tasks.md`, which has 17 top-level tasks and 29 leaf items; this row counts top-level tasks |
| `dynamodb-compatible-api` | **29/29** | **Closed November 14, 2026.** Moved from "Not Started" November 20, 2026. The layer split is its own spec, `dynamodb-independent-layers`, below. Written November 3, 2026, at Clark's request; tasks 27 (multi-region strong consistency), 28 (per-account tables) and 29 (Kinesis destination against real AWS) were added November 11-13. `services/dynamodb/` (behind `DYNAMODB`) serves the DynamoDB and DynamoDB Streams APIs from `dynamodb_gateway_node` and as a `kythira_node` module: the control plane, items with exact decimals and the full expression language, Query/Scan/batch, LSIs and GSIs, transactions, PartiQL, Streams, TTL, Kinesis streaming destinations, backups, PITR, export/import, resource policies, contributor insights, vector search, global tables between Kythira clusters, strongly consistent tables across three regions, per-account tables with capacity quotas, and SigV4 with static keys, IAM or both. The AWS CLI, boto3, aws-sdk-java-v2, the lock client, KCL 2.x and 3.x and Terraform run against it unchanged. `OnDemandThroughput` added November 18. `SSESpecification` came with the KMS spec (task 16). Global tables' `ReplicaUpdates` `Update`, the per-replica overrides and `DeleteTable` of a replica added November 19. Out of scope: DAX, Application Auto Scaling, the legacy 2017.11.29 global tables API, global tables with real AWS regions. See `doc/dynamodb.md`. |
| `multi-raft-transactions` | **17/17** | Moved from "Not Started" November 19, 2026, where it read 17/17. Earlier note: Tasks 1-9 done: envelope, wrapper, split/absorb, host, coordinator, and (November 1, 2026) the leader-side resolver, record cleanup, metrics and the tier-1 bank workload. The bank workload found a multi-raft bug: a write accepted while a split was in flight could apply to the narrowed parent and be lost. That is fixed, including (November 9, 2026) the case of a newly elected leader that still holds an uncommitted split entry (see task 8's notes). Task 9 (November 1, 2026) put the tier-1 surface on the Redis gateway: `MSET`, `MGET`, multi-key `DEL` and `MULTI`/`EXEC` as cross-shard transactions, behind `CONFIG_REDIS_GATEWAY_TRANSACTIONS` and `KYTHIRA_REDIS_TRANSACTIONS=on`. Tier 1 is complete. Task 10 (November 2, 2026) added the timestamp oracle: a counter replicated by an in-host Raft group that owns no keys, served in reserved windows with one heartbeat round per batch, or a deployment hook in its place. Task 11 (November 2, 2026) added `redis_kv_mvcc_state_machine`, the multi-version Redis KV, and the `multi_version_state_machine` concept. Task 12 (November 2, 2026) made snapshot isolation work over versioned shards: every write lands at an oracle timestamp, the first committer wins, and snapshot reads wait for intents that may commit below their read point. Under `mvcc::on` every write takes two phases, a plain write included, because a one-phase entry could slip in below a reader that had already looked. Task 13 (November 2, 2026) added garbage collection: shard leaders propose `gc` up to a safe point sampled from the oracle at least `txn_gc_lifetime` ago, and snapshots older than it fail with `snapshot_too_old`. Task 14 (November 2, 2026) added the tier-2 bank workload, which found and fixed two client read bugs across splits and merges, and the gateway's snapshot build, `CONFIG_REDIS_GATEWAY_SNAPSHOT_ISOLATION`, where `MGET` reads one point in time across shards; gateway `WATCH` moved to task 16, since it needs read validation at commit. Task 16 (November 2, 2026, ahead of 15) added `serializable`: read keys are validated at prepare and read-locked by intents with no command, a read-only transaction commits without a prepare, and the gateway's `WATCH` makes the next `EXEC` a serializable transaction started at the `WATCH`. Task 15 (November 2, 2026) added the container bank chaos test through `redis_gateway_node` (partitions, freezes and a permanent kill; never a restart, since a memory-only voter that restarts empty breaks Raft, which the first draft showed as money created) and a `transactions` axis in the performance report. On the way, an `EXEC` that wrote a watched key someone changed now answers a null array, not an error. Task 17 (November 2, 2026) added the write-skew workload: `snapshot` breaks a two-account minimum balance every round, `serializable` never does. All 17 tasks are done. Written October 23, 2026, at Clark's request. Opt-in atomic multi-key writes across shards with the isolation level chosen per transaction: a `transactional_state_machine` wrapper (lock table and Percolator-style primary-key transaction records inside the state machine, so snapshots and split/absorb carry them) and a stateless coordinator. Tier 1 (tasks 1-9) is read committed, with or without waiting on locks, and needs no clocks. Tier 2 (10-15) adds a Raft-replicated timestamp oracle and a multi-version Redis KV for snapshot isolation. Tier 3 (16-17) is serializable. Unwrapped hosts, including the build cache gateway, are unchanged. |
| `redis-gateway-module` | **8/8** | Moved from "Not Started" November 19, 2026, where it read 8/8. Earlier note: **Closed November 7, 2026.** Built November 5-7 (PRs #699, #700, #706, #708, #715, #723 and the task 7 and 8 PRs). The gateway, the build cache, `redis_gateway_node`, their tests and container scenarios now live in `services/redis/` (`services/redis/README.md` maps the layout; `doc/redis-gateway.md` "Where the code lives"). `scripts/check_module_boundaries.py` holds every `services/*` module to public core headers; `redis-module.yml` (path-filtered, not required) runs the module tests, a module-off build and the container scenarios under Docker and rootless Podman, including a rolling upgrade that mixes the pre-move gateway with the current one. `include/raft/credential_verifier.hpp` is the seam IAM tasks 21-22 plug into. Written November 2, 2026, at Clark's request. Moves the Redis gateway, the build cache it serves, `redis_gateway_node`, its tests and its container scenarios into `services/redis/`, behind the existing `CONFIG_REDIS_GATEWAY` switch (now in `services/redis/Kconfig`, default still on). A new CI check limits every `services/*` module to Kythira's public headers, with the daemon's two `*_impl.hpp` includes allowlisted, and the daemon stops borrowing test-harness code. A path-filtered `redis-module.yml` workflow runs the sccache and cache-cluster scenarios under Docker and rootless Podman on the PRs that touch Redis. Behaviour is unchanged and pinned by golden-byte and surface-snapshot tests. A `credential_verifier` concept in core gives IAM tasks 21-22 a seam, so `AUTH` can accept both ACL passwords and IAM tokens without Redis depending on IAM. |
| `object-store-segment-size-sweep` | **5/5** | Moved from "Not Started" November 19, 2026 (it read 0/5). Tasks 1-3 landed October 24; the real-cloud sweep (task 4) ran October 25-26 with Clark's go: S3 x64 and arm64 in run 40143696448, GCS, OCI, Azure Blob and Alibaba OSS in run 40326601959 (OSS's RAM session expired during the follower cases; it re-ran in 40576544362). Task 5's decision: every size from 64 KiB to 8 MiB keeps the follower run inside the 5 s bound, and no smaller size lowers the 32 KiB p50 by 20%, so `max_segment_bytes` stays 1 MiB, now measured (`doc/cloud_object_persistence.md` "Segment size"). Earlier note: Written October 22, 2026. A real-tier sweep of `max_segment_bytes` for the segmented log and the default it supports. Tasks 1-3 are code and mock tests (follower liveness under a run slower than `election_timeout_max` first); task 4 is a paid real-cloud run that needs Clark's go, and task 5 depends on its numbers. October 22's provider runs already put a ~0.88 MiB segment at 721 ms p99 in-region, so the 1 MiB default stands until the sweep says otherwise. |
| `object-store-encrypted-bucket-checksums` | **6/7** (3b not needed) | Moved from "Not Started" November 19, 2026 (it read 0/7). Task 1's paid spike chose an S3 route, so conditional task 3b ("only if no S3 route survives") never applies; tasks 2-6 landed on that route, including the real-cloud encrypted-bucket legs (task 6). Earlier note: Written October 22, 2026. Keeping `verify_checksums` on for SSE-KMS buckets: task 1 is a paid spike (Clark's go, and encrypted test buckets created first) that measures what S3 and OSS return for SSE-S3, SSE-KMS and DSSE-KMS PUTs with and without explicit checksums, and whether conditional PUT and DELETE still work there; it decides which of the later tasks run. |
| `verifiable-ledger` | **11/11** | Added November 19, 2026; it was written November 2, 2026, alongside `persistent-state-machine` and `file-install-snapshot`, and finished November 10 (PR #765) without ever getting a row. A QLDB-style verifiable ledger in `services/ledger/` behind `KYTHIRA_LEDGER` (default off) with `ledger_node`: tables and documents in a journal hashed into a Merkle accumulator, digests and proofs a client can check, transactions with OCC, history indexes, and segment offload and export to object storage. See `doc/CHANGELOG.md` and the spec's `tasks.md`. |
| `service-colocation` | **11/11** | Added November 19, 2026; written November 13, 2026, built from November 14, and never given a row. The `service_module` interface, `module_registry` and `kythira_node`, which hosts any set of service modules (Redis, DynamoDB, Kinesis, IAM, HSM, KMS, SQS and the rest) on one multi-raft host, each in its own group space. The base the `*-independent-layers` specs below split apart. |
| `kms-compatible-api` | **20/20** | **Closed November 19, 2026.** Moved from "Partially Implemented" the same day, where it read 14/20. Written November 13, 2026: a KMS-compatible API in `services/kms/` behind `KYTHIRA_KMS` on the virtual HSM, with the shared `kms_key_provider` the other services encrypt under. Tasks 1-14 landed by November 18 (task 14 as #833); tasks 15-20 landed November 19, with #837: Kinesis streams encrypted under Kythira's KMS per caller (15), DynamoDB table keys, sealed items, change records, backups and point-in-time archives, and a key per global-table replica (16-17), the AWS CLI, boto3 and Encryption SDK suites plus replay of real AWS KMS recordings (18), docker-chaos with a plaintext scan of the data directories (19), and the operator guide (20). |
| `virtual-hsm` | **15/15** | Moved from "Partially Implemented" November 20, 2026, where it read 14/15. Written November 13, 2026: a virtual PKCS#11 HSM in `services/hsm/` behind `KYTHIRA_HSM`, with Shamir operator unseal, `libkythira_pkcs11.so`, `hsm_node` (#822) and the PKCS#11 consumers (#819). Task 8, node unseal, was the last open: 8a (the key-file sealer and peer exchange) landed earlier, and 8b (sealing node-unseal shares under TPM 2.0 and cloud KMS keys) merged as #842 once #837 was in. Both sub-tasks and task 8's parent box are ticked. |
| `ca-cluster-node-ami-retention` | **7/7** | **Closed November 26, 2026.** Moved from "Not Started" November 30, 2026, where it read 0/7: the pruner merged as #939 (November 21) and its first live run, on Clark's go, is recorded in #974. Earlier note: Written November 19, 2026 (priority item BC), from a follow-up an earlier spec named and left out. Spec only; building it needs Clark's go. A dry-run-by-default pruner (`scripts/ami-retention/prune-amis.sh`) for the AMIs and snapshots every `ami-build` run leaves behind (`ca-cluster-node-ami` Requirement 13 AC 5). It keeps the newest N per architecture and chaos-node class, anything younger than a minimum age, anything tagged `kythira:retain=true` and anything an instance or launch template still uses; IAM deletes are narrowed to the `kythira:component` tag. Deletes AMIs and its first live run is real-cloud, hence the go. |
| `sqs-compatible-queues` | **14/14** | **Closed November 28, 2026.** Moved from "Partially Implemented" November 30, 2026, where it read 1/14: tasks 2-14 merged as #993, the rebuilt form of #904. Earlier note: Written November 17, 2026, at Clark's request: SQS queues in `services/sqs/` (module number 9), both wire protocols (JSON and query), long polling, dead-letter queues and move tasks, encryption at rest, partitioning, and an HTTPS bridge that takes deliveries from real SNS. Task 1 (module skeleton and wire evidence) merged as #873. Tasks 2-12 and the task 13 bundle are PR #904, and a real-SQS run on November 19 passed every Kythira suite; task 14 (documentation) is left. |
| `raft-log-encryption` | **7/7** | **Closed November 29, 2026.** Moved from "Partially Implemented" November 30, 2026, where it read 2/7: task 7 (overhead rows) merged as #890 and tasks 3 and 5 as #1015. Earlier note: Written November 19, 2026 (spec merged November 20): Raft log records and snapshots sealed at rest under a key ring, so the docker-chaos plaintext scan no longer needs its Raft-log exception. Tasks 1 (key ring and record cipher in core) and 2 (sealed records and snapshot in `binary_file_persistence_engine`) landed as #879. Service Raft logs sealed under `kms_key_provider` are PR #880 and the overhead measurement is PR #890; migration both ways with rotation (3), the chaos scan without the exception (6) and the rest are open. |
| `multi-raft-message-batching` | **10/10** | **Closed December 6, 2026.** Moved from "Partially Implemented" December 6, 2026: task 10 (#1087) adds batches to the three CoAP backends (libcoap, libnyoci, cantcoap; not offered under OSCORE) after tasks 1-9 (#929, #930, #931, #933, #960). Task 9's measurement turned batching on by default in `cmd/multi_raft_node` (decision November 21, 2026; `--batching 0` turns it off).

### Not Started

| Spec | Tasks | Notes |
|------|-------|-------|
| `metal-host-lifecycle` | 9/22 | Written November 27, 2026, at Clark's request ("I need a way to provision and de-provision bare metal hosts"): a `metal` service module (number 13) that owns every physical host's lifecycle, from discovery, netboot, TPM-attested enrollment and checks to service, drain, wipe and retirement, plus a stateless boot layer on the hosts' LAN (proxyDHCP beside the existing DHCP server, iPXE, HTTPS, Redfish/IPMI/helm/manual power drivers). Two host classes: storage hosts (one role at a time: khold, S3 storage or VM host) and diskless hosts (VM hosts only). Every host netboots an immutable image; local drives hold data only. Clark confirmed 2026-11-27: storage roles run on the Kythira host image, one role per storage host, and each new AZ or region (including one that will be disconnected) is seeded from an existing AZ. Pairs with antikythera's `server-provisioning` spec. Task 1 (module skeleton, `KYTHIRA_METAL_ROLES`, `metal_node` placeholder), task 2 (the host registry state machine), task 3 (the admin API and `kythira-metal` CLI), task 4a (the workflow engine, boot-node step agent and simulated driver), task 4b (metal_node serving the API over a Raft-backed registry), task 4c (every workflow in containers under Docker and rootless Podman), task 5a (the boot layer's core: discovery reports, boot scripts by state, measured provisioning files, dnsmasq configuration and the boot surface without a transport), task 8 (TPM enrollment and renewal, checked against swtpm) task 2b (rack records with spine and power domain), task 18 (service layouts in the registry, API and provisioning file) task 11 (joins and drains through the owning services, metal's side) and task 19 (19a, layout changes in service: staged layout, partial drain, reboot check, drive sanitize, socket split; 19b, S3 service VM enrollment and renewal through the host's TPM), December 14, 2026, done. Amended December 8, 2026, at Clark's request: a storage VM host may carry a service layout of khold and S3 service VMs that hull starts on whole drives (Requirement 17, tasks 18-20); bare-metal storage roles stay. |
| `az-cold-start` | 5/19 | Re-checked December 9, 2026: tasks 1, 8, 9, 11 and 18 merged (#1016, #1048, #1050, #1051, #1049, #1017, #1019). Task 12's core `raft::recovery_mode` is in (#1018), but the task stays open until the EC2 controller, the khold controller library and metal each hold one. The rest wait on the metal stack, the EC2 module and khold. Written November 27, 2026, at Clark's request ("a spec for a full power outage recovery of an entire AZ, where the control plane lives on VMs in EC2 ... some sort of reboot stability plan"): a checked cold-start dependency graph; a bootstrap tier of pinned control-plane VMs that helm restarts from signed standing sets with no controller; local last-known-good image boot (amends metal's netboot-every-time); tiered, staggered local power-on with power-domain budgets; standing khold attachments; bootstrap identity certificates and HSM node unseal from sealed instance secrets; a committed time floor; controller recovery mode; customer instance restart waves; break-glass restore from off-AZ snapshots; cold-start drills in simulation on PRs, weekly in QEMU, on real hardware on Clark's go. Pairs with antikythera's `cold-start` spec. |
| `khold-block-service` | 20/33 | Written November 25, 2026, at Clark's request after a goals discussion in the "Spec the khold block server" thread: khold, a Kythira service that stores antikythera network volumes in Raft stripe groups and speaks hold wire version 2 to oar-blk, beside antikythera's hold until it reaches feature and testing parity, after which hold is retired. Decisions: the controller owns membership, attachments, keys and QoS while Raft only picks leaders; `general` is two data replicas plus a log-only witness, `provisioned` three; volumes are striped over `G` groups chosen from servers' reported link and drive capacity (1 GbE to 200 GbE, measured at 1 and 25 GbE); thin provisioning with optional overcommit; a disk error on a leader fails over (hold's open gap); gateway and data layers per the independent-layers rule, with tests for every migration path both ways, including live hold ↔ khold mirror migrations. Phase 2 adds snapshots, hydration and re-striping. Done: task 2 (antikythera#117: hold wire v2, `VolumeLayout`, khold reports, vectors 6-11) and task 1 (the `services/khold/` skeleton, the `antikythera-proto` overlay port, a vectors test, `khold-module.yml`; GCC only until the clang legs reach Clang 19). Core: task 3 (`append_sink_persistence`, payloads beside descriptor-only logs), task 4 (witness voters: `promote_to_witness`, witnesses in configurations and snapshots, descriptor-only replication) and task 5 (per-group commit predicates: `all_in_sync` with lagging and in-sync markers after a member deadline, or `majority`) on PR #971; task 6 (the block store: sparse data and meta per replica, punch for `DISCARD`/`WRITE_ZEROES`, `no_space` before append, I/O errors as store failures or bad blocks, crash tests at every step). task 7 (the stripe group state machine: log commands, admission and fencing, QoS share, membership steps, suspect ranges and reconcile; opt-in leader leases for reads in the Raft core) and task 8 (`khold_sim`: seeded crashes, cuts and lossy links on one stripe group, checked for per-block linearizability and replica convergence; real time until the Raft core has a clock seam) and task 9 (the co-located gateway function: sessions, `HELLO` admission, per-attachment QoS, redirects to layout members, fair queueing, in-process hand-off). Task 10 in progress: a failed store fails over (`media_error`, leadership handed over, campaigns suppressed in the Raft core) bad reads are repaired from a peer, and fail-slow members are held lagging or hand leadership over, a follower past the bounded payload window catches up by region copy, rebuild is paced and skips unwritten ranges, and group snapshots carry a changed-region map so an install rebuilds only what changed. Membership follows the layout one step at a time (a moved leader hands over first), so a replica moves to another server while writes run. Amended December 28, 2026: task 33, khold's half of metal's host link (join, refresh, drain with refusals and forced drains, absence), so metal can drain a khold host; the controller library's half is done, the wire in `khold_testctl` is left. Task 21 (December 28, 2026): the EC2 module picks each volume class's backend (`EC2_VOLUME_BACKENDS`, `hold` by default) and runs khold's controller beside the hold volume master on each volume group's leader over records committed in khold's own space (`hosted_controller.hpp`), through the core `raft/block_volume_backend.hpp`; `ec2_node` hosts the groups with EC2 task 13. |
| `ec2-controller-scale` | 0/15 | Written November 27, 2026, at Clark's request ("I want them all in three separate specs") from the AntiKythera scaling analysis (`/mnt/project-files/audits/antikythera-scaling-limits-2026-11-27.md`). Fixes what breaks in the EC2 controller as a zone grows toward a million servers: VPC state signed once per change as antikythera VPC streams with per-server references instead of per-server frames, coalescing, Merkle batch signatures for per-server frames (key stays in KMS), a frame store and mapping lookups, VTEP credentials and reusable VNIs/MACs, ClientToken records off the catalog, placement by capacity index and sampling, usage reports on a stream, per-cell rate limits and a mass-silence brake on silence-driven actions, a placement driver for the module's shards, a hold cap and a khold 5,000-groups benchmark, and a 100,000-helm scale harness. Companion of antikythera `fleet-scale-networking` and `fleet-cells`. Tasks 1-6, 10 and 11 built 2026-12-29 (harness results in `services/ec2/scale/results-baseline.md`); their wiring into `ec2_node` waits for EC2 task 13, and tasks 7-9 and 12 need instances. |
| `fleet-cells` | 0/18 | Written November 27, 2026, with `ec2-controller-scale`: splits an availability zone into cells of 10,000-25,000 servers, each with its own EC2 data layer, fleet tier, frame store, delegated signing key (certified by a regional root), CA intermediates, edge group, boot servers and rack boot caches, chunk cache for machine images and snapshots, and telemetry collectors, under a thin regional layer (API, IAM, KMS, VPC objects and streams, ID blocks, cell router, prefix plan). Also content-addressed host images, staged rollouts with canaries, hull live update via kexec, and cell create/split/merge/retire tested both ways. One cell stays the default. Spec only. |
| `dynamodb-independent-layers` | **11/11** | Written November 17, 2026, under Clark's independent-layers rule (each layer co-located or on its own nodes, never a required split, migration both ways, with tasks that test the migration paths). DynamoDB's gateway, front end and data layer chosen per node by `KYTHIRA_DYNAMODB_ROLES`. Tasks 1 (roles, #863) and 2 (leader-side workers only in the data role, #865) are on `main`; task 3 adds `remote_backend` and `hybrid_backend`, so item ops run from a node with no replica, and task 4 serves clients from a front end with no replica (`KYTHIRA_DYNAMODB_DATA_NODES`, `KYTHIRA_DYNAMODB_FRONT_ENDS`). Task 5 runs a gateway apart from its front end (`KYTHIRA_DYNAMODB_FRONT_END_NODES`, the authenticated-call handoff, drain and layer-identity route checks). Task 7 adds the migration calls: the `evacuate` admin calls over core's `replica_evacuator`, joining data nodes outside `KYTHIRA_DYNAMODB_VOTERS`, split id ranges claimed through the catalog and never reused, the refusal to start without `data` while holding replicas, and `store-move`, which moves the change log between a volume and the node's own directory in place. Task 6 keeps a data node's change log in a volume on a segment node when it lacks the `segments` role (`KYTHIRA_DYNAMODB_SEGMENT_NODES`; `KYTHIRA_DYNAMODB_ROLES=segments` is a segment node), with each replica's volume recorded in the catalog, lost segment nodes' volumes moved by the catalog leader, and a replica on a new volume fetching its open stream from a peer. Task 8 tests every migration path both ways: six in-process cases (`dynamodb_migration_paths_test`) and a container scenario (`services/dynamodb/tools/migration/run_migration.sh`, Docker and rootless Podman in the module's CI job) that kills one node of each layer on the way. Task 9 adds the four-service compose layout the conformance clients run on (`KYTHIRA_DYNAMODB_LAYOUT=split`), tests that Kinesis destinations publish in process only beside Kinesis's gateway and front end, and measures each layout (`measure_layers.sh`, numbers in `doc/dynamodb.md`). Task 10's CI half replays the operations corpus on the split layout; its real-cloud bundle (`layers_on_aws.sh`, the dispatch-only `layers-on-aws` job) passed against real AWS December 4, 2026 (run 47285685039, about $0.02): four SDK clients with the same outcomes on AWS and the split layout, KCL 3.x on real Kinesis, the Kinesis destination to real Kinesis, and table keys from AWS KMS. Task 11 is `services/dynamodb/doc/independent-layers.md`. |
| `s3-compatible-storage` | 0/24 | Written November 17, 2026, at Clark's request: an S3-compatible object service in `services/s3/` on IAM SigV4, `kythira_node` and the shared `kms_key_provider` (SSE-KMS), with layers that can split per the independent-layers rule. Task 1 (module skeleton, API coverage check, recorded wire evidence) is PR #872; tasks 2-10 are PR #906, stacked on it; task 11 (SSE) is in progress. |
| `heavy-translation-unit-split` | 8/8 (done) | Follow-up December 17, 2026: core's HTTPS server and mTLS client compile once in `kythira_https` (#1238), and the DynamoDB test fixture's handler registration once for its 22 tests; locally on g++-14 `kinesis_gateway_test` 179 to 88 s, `sns_node/main.cpp` 184 to 101 s, `dynamodb_table_keys_test` 123 to 72 s. The Redis file-store stack and the DynamoDB daemon and registrar stay heavy: their cost is per-wire or per-storage instantiation that a split would leave pooled (`tasks.md` task 8). After measurement December 15, 2026 (task 8, same cold hosted inventory as task 1): the `heavy_tu` pool's summed compile, the floor of a cold build's serial tail, fell from 292 to 268 min on clang++-18 x64 (-8%) and from 289 to 246 min on g++-14 x64 (-15%), while `main` grew by 23 TUs in between; total cold compile 752 to 759 min and 706 to 666 min. RSS still keeps 73 TUs over the 3 GiB budget in the pool; the remaining heavy stacks are listed in `tasks.md` task 8. Task 2 done December 14, 2026: `ca_cluster_node`'s plain-TCP and TLS stacks compile in `run_plain.cpp` and `run_tls.cpp`, apart from `main.cpp`; task 3 closed. Task 5: the ten pooled Beast and Proxygen tests, `three_way_http_transport_equivalence_test` among them, share one compiled client and server per transport (`kythira_test_{httplib,beast,proxygen}_instantiations`). `redis_gateway_integration_test` and `redis_script_test` join the shared Redis gateway bundles, closing task 5. Task 6: `scripts/report-slow-tus.py` lists every cache-miss compile over 120 s in the Build & Test and Full suite job summaries (warning only). Task 7: every touched daemon's `--help` and usage output and the `ctest -N` names are unchanged against the pre-split commit. Task 1 (cold inventory) done December 11, 2026: the `heavy_tu` pool's 119 TUs sum to about 290 min on each Folly leg; most of a heavy TU's time is the optimizer and code generation over the whole stack it instantiates; the Redis gateway and the daemon/registrar pairs come first. Task 4 (Redis gateway, #1159) done and task 3 in progress December 12, 2026: where a daemon serves the CBOR wire its host type is `kythira_node_host`, so the daemon and the kythira_node module now share one compiled module stack (Redis, IAM, Kinesis, SNS, metal, SQS; DynamoDB, ledger and S3 use the JSON wire and cannot); about 21 minutes less in the serial pool chain on clang++-18. Task 5 started: the DynamoDB cluster tests share one `run_cluster` instantiation (#1165). Written December 4, 2026, at Clark's request, from the precompiled-header analysis (thread "Assess precompiled headers for Kythira"), which found PCH a small lever and named three bigger ones. Shortens the serial tail of CI builds: on `main` run 47291160500 the first 90% of compiles finished in 22-27 minutes and the `heavy_tu=1` pool then compiled its members one at a time for 34 more minutes on clang++-18 x64 and 122 on g++-14 x64. Cold inventory of every heavy TU first; then one stack instantiation per TU with `extern template` (the `cmd/chaos_node/run_node.hpp` pattern), CLI code apart from the stack, daemon and module sharing one instantiation where the types match, heavy TUs in `OBJECT` libraries so only they are pooled, a 120 s / 3 GiB per-TU budget with a warning report, and an after measurement. Worst measured files: `iam_node/main.cpp` 468 s and 2.9 GB, `ca_cluster_node/main.cpp` 184 s (two stacks in one TU). |
| `shared-raft-instantiations` | 7/7 (done) | After measurement December 13, 2026 (task 7): the 51 migrated test TUs plus the seven shared instantiations take 39% less cold compile CPU on clang++-18 (3,209 s to 1,952 s) and 33% less on g++-14 (2,375 s to 1,591 s). Pilot gate PASSED December 12, 2026 (#1168): ten tests' cold compile CPU fell 58% on clang++-18 and 53% on g++-14, the shared instantiation included; 108 test bundles collapse to 50 distinct. Task 3 done (#1170: 29 tests on four shared `node<>` bundles); task 4 done (#1171, #1175 and this PR: 22 `multi_raft` fabric and Redis gateway tests share their group `node<>`, and the Redis ones their gateway too); task 5 (production) found one duplicate left, the HSM module, now compiled once; task 6 adds the drift check (`scripts/check_duplicate_raft_bundles.py`, warning only) and the steering text. Written December 4, 2026, with `heavy-translation-unit-split`. Compiles common `node<...>` and `multi_raft<...>` instantiations once in a library instead of in every test: 64 test files instantiate `node`, 47 define their own simulator bundle, and about 35 of those 47 collapse into six identical bundles. Canonical bundles in `tests/support/`, explicit instantiation definitions in `kythira_test_raft_instantiations`, `extern template` in the headers, then production bundles shared by several TUs. A 10-test pilot must save 25% of their compile time on clang++-18 and g++-14 or the spec stops. |
| `test-optimization-level` | **Closed** (3/6, 3 not needed) | Written December 4, 2026, with `heavy-translation-unit-split`. Task 1 (the knob, default off) done December 11, 2026. Task 2's compile measurement (December 12, 2026): -O1 cuts test-TU compile CPU 10.9% on clang++-18 and 30.9% on g++-14 (-O2: 1.8% and 6.6%), so the both-compilers 25% gate fails on clang. Clark closed the spec the same day with the knob at `default` (kept for local use, `doc/ci_build_cache.md`). 70% of a test TU's compile time is the -O3 backend. Adds `KYTHIRA_TEST_OPTIMIZATION` (`default`, `O2`, `O1`), a directory-scoped `CMAKE_CXX_FLAGS_RELEASE` override applied only in `tests/` and `services/*/tests/`, keeping `-DNDEBUG` (Folly/Proxygen layouts depend on it) and leaving every shipped target untouched. Six cold CI builds measure it; CI adopts a level only if test-TU compile time drops 25% on both compilers and the Test step grows no more than 20%. |

This table was **empty on October 4, 2026, which undercounted it**: the
re-check that emptied it moved the two stale rows out but did not add the
specs written in the days before it that still had no implementation on
`main`. Re-checked October 6 against `main` and the open pull requests;
specs that have landed in part, or whose work sits in an open PR, are in
"Partially Implemented" below with the PR named.

`oci-build-cache` moved to "Partially Implemented" on September 9, 2026,
the same direction `transport-multi-serializer` moved and for the same
reason — while the work was happening rather than long after. Nine of its
twelve tasks are done and both caches are live on `main`; what is left is
one second-run threshold reading, a month-one bill that cannot be read
until there is a month, and this close-out. Worth recording here because
the spec's own premise did not survive: it argued for moving the compiler
cache out of GitHub's 10 GB Actions cache to relieve the ceiling, and
measurement showed ccache was 0.60 GiB of it. The ceiling was never the
problem. The win is real but different — eviction stopped being expensive.
It moved again on October 9, 2026, to "Complete since August 28" above,
when task 11's full-month audit came in under both of Requirement 6.5's
ceilings.

`oci-cloud-provider` came **off** this table on August 12, 2026 — the fifth
spec caught by the drift pattern this table documents below, and the most
extreme case: the row still read "0/8, Task 0 spike only" while its own
`tasks.md` reads 8/8 with every task not merely implemented but
**live-verified** — both real-OCI suites green against a real tenancy, the
`oci` CI job running keyless under Workload Identity Federation (first green
run 31564877239, August 12), and the same day's Requirement 4.4 close-out
putting the first code from this tree onto a real OCI instance (PR #229;
see the Cloud Provider Support section's OCI bullet for the full account).
`include/raft/oci_instance_pool_quorum_manager.hpp`,
`oci_certificates_provider.hpp`, the mock tier, and nine `oci_*` test
binaries all exist in-tree.

`protobuf-rpc-serializer` came **off** this table on August 4, 2026 — it was
listed here as "0/44 design-only" long after it had actually shipped. Its
own `tasks.md` reads 44/44, `include/raft/protobuf_serializer.hpp` exists,
and five `protobuf_*` test binaries run in CI (present by name in run
30947491385's JUnit artifacts). Same correction, same day, applied to
`gcp-cloud-services` (13/13, live-verified), `ion-rpc-serializer` (45/45),
and `grpc-transport` (see below) — four specs that had all shipped while
this table still called them unstarted.

`transport-multi-serializer` moved to "Partially Implemented" on August 6,
2026 — the opposite direction, and while the work was happening rather than
long after, which is the point. Its `tasks.md` carries the detail, including
two decisions the design doc left open (an empty `Accept` means "no
preference", and the peer's ordering wins) and one bug found and fixed inside
the same change: `Accept: */*` — curl's default header — initially matched
nothing and would have been answered with 406.

### Partially Implemented

| Spec | Tasks | Notes |
|------|-------|-------|
| `cairn-chaos-testing` | 13/14 | Re-checked November 19, 2026: tasks 12-14 are done (the reporter and `doc/chaos-findings.md`, M2's first real hunt and M3's flaky Real Cloud Tests scenario, November 10, PRs #743 and #749). Only task 11, M1, is open: 3 of 5 runs found the seeded bug against a bar of 4, and the re-run waits for Clark's local GPU hardware. Earlier note: Written October 21, 2026, from Clark's Cairn × Kythira design doc. On-demand, AI-driven exploratory fault injection: Cairn v0.2.1, run unmodified, drives the `tests/docker_chaos/` cluster through a typed tool server, and every confirmed violation becomes an LLM-free replay plus a draft `ChaosCluster` test. M0 (tasks 1-8) needs no LLM. **Tasks 1-10 are done. M1 (task 11) ran twice on October 29-30: Qwen3-Coder-30B Q4 found the seeded bug 0 of 5 times (bootstrap JSON failures, with llama-server missing `--jinja`); Qwen3.8-27B with `--jinja --no-reasoning-preserve --reasoning-budget 0` found it 3 of 5 times, in 29 to 72 minutes, one short of the 4-of-5 bar. Task 12 (November 1): `chaos_ctl report` writes a replay file, a draft `ChaosCluster` test (`tests/docker_chaos/findings/`, run by `docker-chaos-findings`) and a `doc/chaos-findings.md` entry per finding; the three M1 finds are its first entries.** Task 2 (October 23): chaos_node now serves real `GET /log/<i>` and `/log?from=&to=`, a `/status` with `leader_id`, log bounds and membership, `/elections` (every term the node won, recorded in `become_leader()`, so split brain is checked exactly rather than sampled), `/kv/<k>` in linearizable and local modes, CAS on `POST /command`, and `/membership/{add,remove}`. Task 3 (October 24): `ChaosCluster` takes a node table, `ChaosNode` gains pause, delay and loss, and `docker/chaos-5-compose.yml` is a 5-node target exercised by `five_node_test.cpp`. Task 4 (October 24): `cmd/chaos_workload` writes a Jepsen-style JSONL history (`tests/docker_chaos/history.hpp`) with `fail` only for operations that certainly did not happen. Task 5 (October 24): header-only checkers in `tests/docker_chaos/checkers/`: a per-key WGL linearizability search over a register-with-CAS model (a search budget yields `unknown`, never `ok`; local-mode reads are kept apart), Raft election safety, log matching, state-machine safety and leader completeness from the control plane, and a liveness bound of k × `ELECTION_TIMEOUT_MAX_MS` × `KYTHIRA_TEST_TIMEOUT_SCALE`, each unit tested against known-bad inputs. Task 6 (October 24): `ChaosFixture` runs the workload and all three checkers over every case of the six scripted suites; the first run flagged nothing under Docker or rootless Podman. Task 7 (October 24): `cmd/chaos_ctl` runs the 16 tools one process per call over a run directory, logs each call before and after it runs, checks Raft safety after every fault, and replays or ddmin-minimizes a schedule log without a model; `fault.failpoint` takes only the names in the generated `docker/cairn/failpoints.allowlist`. Building it found that the `raft/network/*` failpoints never fire in chaos_node (only the simulator transport evaluates them), so `election_recovery_test`'s `election_after_fiu_network_isolation` isolated nothing. Fixed October 28: `tcp_rpc` and `tls_tcp_rpc` now evaluate the same five `raft/network/send_*` names, and the generated allowlist carries them. Task 8.1 (October 24): `docker/container_api_proxy/` gains a `chaos_ctl` mode, the tool server's only way to the runtime: kill, stop, start, pause, unpause and the `os_faults.hpp` tc/iptables execs, on containers carrying the run's label, everything else 403. Tasks 8.2-8.4 (October 24): `docker/cairn/cairn-compose.yml` fences the cluster, the tool server (chaos_ctl, docker CLI to the proxy) and the engine on internal networks, with `docker/cairn/egress_proxy/` the only way out (model hosts only); `scripts/cairn/kill.sh` stops all of it; `scripts/cairn/fence-check.sh` (`docker-cairn-fence-tests`) checks the fence from a worker's seat and replays the fenced run on the host. Task 1 (October 28): Cairn has no MCP and publishes no engine image; only its Pi worker can use llama.cpp, unmodified. Task 9 (October 28): a `-DKYTHIRA_CHAOS_SEEDED_BUG=vote_term` image that grants a second vote in a term, caught by a hand-written schedule and its replays. Task 10 (October 28): agents reach `chaos_ctl` through `chaos_http.py` and a `chaos` command in a Pi-only worker image; Cairn's dispatcher reaches the runtime only through the API proxy's new `cairn_dispatcher` mode; the engine is built unmodified from the pinned commit and kept off the workers' network; `dispatch.yaml` routes to a rented GPU's llama-server over an SSH tunnel; six invariant projects and `scripts/cairn/start-run.sh`. Checked end to end under rootless Podman with a stand-in model. |
| `object-store-batched-layout` | 10/11 | Unchanged November 19, 2026: only task 11, the optional `raft_object_backup relayout`, pending open question 2. Earlier note: Open-tasks item 15. Tasks 1-9 on `main` (October 20-21, 2026): one hard-state write per RequestVote (the election rule is `4 × p99(PUT)`), the opt-in combined hard state (`2 ×`) with lazy in-place migration, the opt-in segmented log (one PUT per segment of an AppendEntries run), chain-walk recovery with stray hygiene (which fixed a compaction that could leave a stray as the log start), backup and restore for both, and the operating envelope in `doc/cloud_object_persistence.md`. Task 10 closed October 22, 2026: every case passed on all five providers (runs 39727417123 and 39776156973). A 100-entry segment costs about one PUT, a ~0.88 MiB one at most 721 ms p99 in-region, so the 1 MiB default stands; write-behind measured 2.2-4.5x the synchronous commit rate. Task 11 (`relayout`) is optional. Residual gaps are listed in full under Cloud Provider Support below. |
| `kinesis-compatible-streams` | 17/19 | Re-checked November 19, 2026: open are task 8 (throughput limits, leader-side token buckets and the hot-shard measurement row) and task 19 (channels: delivery to S3 and S3 Tables), whose stack #838, #839 and #851 has merged; #840 (storage class and bucket owner) is open; it was held until #837 landed, which it did on November 19. Earlier note: Written November 3, 2026, at Clark's request, from the "Kinesis on Kythira" scoping doc and his answers that day: a general Kinesis Data Streams service for every use case AWS supports, with full AWS behaviour as user-selectable profile switches (default `aws`). Lives in `services/kinesis/` behind `KINESIS` (default off) with a separate `kinesis_gateway_node`. A Kinesis shard is a routing key, not a Raft group, so resharding is logical (tier-1 transactions across groups) and Kythira rebalances underneath. Record bytes live in a new core `record_segment_store` (local segments outside the snapshot, peer fetch, leader-proposed trim, object-store tiering for retention up to 365 days, encryption at rest), which DynamoDB's change log reuses. Sequence numbers come from a per-shard counter, iterators are HMAC tokens, enhanced fan-out runs over HTTP/2 event streams. KCL 2.x first with a native lease layer (a Lease API plus a Java `LeaseRefresher` library), then KCL 2.x and 3.x on Kythira DynamoDB, DynamoDB Local and AWS DynamoDB. Built after `iam-compatible-auth` task 13. Status November 17, 2026: tasks 1-7 and 9-18 done. Open: task 8's throughput measurement re-run on separate disks (needs hardware), and task 19, Channel delivery to S3 and S3 Tables (Requirement 18), added that day at Clark's call. |
| `kinesis-independent-layers` | 10/17 | Re-checked November 30, 2026: tasks 2, 6-8, 10, 13 and 14 have merged since (#940, #950-#952, #961, #962, #966, #968, #970, #984), so 1, 2, 5-10, 13 and 14 are ticked. Tasks 3 (layer identity) and 4 (role validation) are open PRs #1041 and #1039 in the Kinesis layers stack, and 17 (operator's guide) is #1037. Tasks 11 and 12 keep their core on `main` (`layer_membership.hpp`, `layer_capacity.hpp`), but no Kinesis process runs the membership group or the capacity policy yet (Redis's gateway is the only consumer). 15 is cloud work and 16 is real AWS (Clark's go). Earlier note: Re-checked November 20, 2026: tasks 1 (`segment_store` in core), 5 (route cache in core) and 9 (volume service and `remote_segment_store`, #862) are on `main`, and `KINESIS_ROLES` parsing (#891) has merged though task 4's box stays open for the rest of its role validation. The stateless layers' member list (#883) and their scaling on load (#886) have merged too, ahead of their own task boxes. Earlier note: Written November 17, 2026 (PR #843), at Clark's request: Kinesis's gateway, front end, data layer and segment store can each run on their own nodes (`KINESIS_ROLES`), co-located stays the default and is never required, every layout change migrates both ways, and every migration path has a test. Defines the core pieces the DynamoDB, KMS and HSM independent-layers specs reuse: `segment_store`, layer identity, the route cache and the layer membership group. Built from November 18, 2026: task 1 (`include/raft/segment_store.hpp`, the record segment store as an interface the Kinesis and DynamoDB state machines hold by pointer) done. |
| `redis-general-data-types` | 20/57 | Re-checked November 30, 2026: phase 1 tasks 1-13 landed with #858, #859 and #988, and the layer tasks 15-19 with the Redis layers PRs (#881-#885, #975-#978, #983), so 0-13, 15-19 and 25 are ticked. Open PRs: #986 (task 20, every layer migration path both ways) and #989 (tasks 14, 21 and 22; task 21's real-AWS recording needs Clark's go). Task 43 has its file framing from `redis-migration-tooling` task 1 (#887) but not its value codec or commands. Earlier note: Re-checked November 20, 2026: tasks 0 and 25 (the Lua 5.1 overlay port with deterministic numbers and the script sandbox, ahead of order) are ticked on `main`. Task 1 (command registry) is PR #857, with #858 (format 0x03 log records) and #859 (command time floor, KRV3 header) stacked on it; tasks 2-22 are built and waiting behind them, with task 21's real-AWS interop run pending Clark's setup of the `redis-aws-interop` environment. The layer split is PRs #881 (`KYTHIRA_REDIS_ROLES`), #882, #884 and #885; the differential harness against Redis 7.2 and Valkey 8 merged as #888. Moved from "Not Started" November 19, 2026. Earlier note: Written November 17, 2026, at Clark's request ("1-3, then 3-6", then "a phase three to capture the rest of Redis"; layers that can be split and merged). The follow-on to `redis-compatible-kv`, which stays the record of the sccache server. Phase 1 (tasks 0-22): string basics, the `EXPIRE` family, `SCAN` and admin tools, and hashes, sets and non-blocking lists as typed values, with a leader-stamped command time so `apply()` stays clock-free, a general `exec` log record behind a one-way format gate, a per-prefix mutability rule so the sccache prefix stays immutable, and ACL categories; `INCRBYFLOAT` computes in binary128 on every architecture and prints as Redis does. Phase 2 (tasks 23-36): blocking list pops, Lua scripts and functions (single-shard in `apply()`, cross-shard run once in a multi-Raft transaction), pub/sub and keyspace notifications outside Raft, a replicated ACL, and the Redis Cluster protocol as a compatibility mode for cluster-only clients. Phase 3 (tasks 37-56): sorted sets, geo, streams, bitmaps, HyperLogLog, hash field expiry, `SORT`, multiple databases, `DUMP`/`RESTORE`/`MIGRATE`, the server surface (`CONFIG`, `CLIENT` with tracking, `MONITOR`, `WAIT`), `maxmemory` policies and Redis 8's JSON, probabilistic, vector-set and time-series types, each deviation from Redis listed (D1-D23); the `FT.*` query engine gets its own scoping spec. Gateway, front-end and data layers (`KYTHIRA_REDIS_ROLES`, co-located by default) reuse `kinesis-independent-layers`' shared pieces, with tasks testing every split and merge path both ways and ElastiCache/MemoryDB interop. Task 0 also updated `redis-compatible-kv`'s Non-Goals, which still listed transactions. |
| `hsm-independent-layers` | 3/9 | Written November 17, 2026, under the independent-layers rule. Tasks 2 (crypto member list), 3 (remote store with seal-carrying barriers, #867) and 4 (endpoint relay) are on `main`. `KYTHIRA_HSM_ROLES` parsing and checks (#902) merged November 20, though task 1's box is still open; the rest (consumers in split layouts, migration path tests, per-role plaintext scan, CloudHSM interop, documentation) waited on `virtual-hsm` task 8, which #842 finished on November 20. |
| `kms-independent-layers` | **8/8** | Moved from "Not Started" November 20, 2026. Written November 17, 2026 (PR #843), at Clark's request ("Do the same for DDB, KMS, and HSM"): the KMS's gateway, front end and data layer (the catalog group) can each run on their own nodes (`KYTHIRA_KMS_ROLES`), co-located stays the default and is never required, every layout change migrates both ways with its own test, and real-AWS interoperability is tested as far as AWS allows. Task 1 (November 18, 2026): handlers and jobs reach the catalog only through `kms_catalog_access.hpp` (a value-returning reader, a read barrier and proposals); the module and every API test use the co-located implementation. Task 2: background jobs run on the holder of a job lease (a catalog record with a fencing token checked in `apply()`), not on the catalog leader. Task 3 (PRs #869 and #892): data nodes serve the catalog over `/v1/kms/catalog/*`, a front end without a replica reads and writes it through `remote_catalog_access`, `KYTHIRA_KMS_ROLES` picks a node's layers, and `KYTHIRA_KMS_BOUNDED_STALENESS_MS` is the opt-in staleness switch. Task 4 (November 27, 2026): a gateway alone (`KYTHIRA_KMS_ROLES=gateway`) verifies SigV4 and hands each call to a front end on another node over `/v1/kms/front-end/call` (`kms_front_end_api.hpp`), retrying elsewhere only when the call cannot have run; front ends share the quotas over the live ones (`KYTHIRA_KMS_FRONT_END_URLS` plus health probes); layer identities are held to their roles route by route. Task 5 (November 27, 2026): only a node with the KMS front end publishes `kms.client`, a consumer beside a KMS without one refuses to start naming `KYTHIRA_KMS_ROLES`, and `kythira_node_kms_consumers_test` runs Kinesis and DynamoDB against a co-located and a remote front end. Task 6 (November 28, 2026): the data role moves through `/v1/kms/membership/evacuate` (learner, promote, leadership transfer, remove) with joining data nodes and a release marker, `kms_node_migration_test` covers every path both ways, and `hsm_chaos_test`'s KMS-layers case runs the full path both ways in containers with HSM and KMS faults (Docker and rootless Podman). Task 8 (November 30, 2026): `kms_node_cluster_test` scans every member's files after a workload through a lone gateway (no plaintext or data key anywhere, no HSM PIN on the gateway or data nodes), and `services/kms/doc/independent-layers.md` documents secrets by layer, sizing and the migration runbook. Task 7's CI half (the client suites and the AWS recording replay through a lone gateway) is built, and so is its real-cloud bundle (`kms-module.yml`'s dispatch-only `layers-on-aws` job: an Encryption SDK keyring mixing a Kythira key and an AWS key, and Kinesis and DynamoDB moving between the `kythira` and `aws` providers), whose first run on December 1, 2026 passed against real AWS KMS. |
| `sns-compatible-notifications` | 2/13 | Written November 17, 2026, at Clark's request: SNS topics, subscriptions, filter policies and delivery workers in `services/sns/` (module number 10), delivering to Kythira SQS, real SQS, HTTP(S) and SMTP with signed messages, archive and replay. Depends on `sqs-compatible-queues` tasks 1-4 for SQS delivery. Task 1 is done: the module skeleton and coverage check (#875) and the recorded client wire evidence and real SNS HTTPS deliveries (#876). Task 2 (topic state machine and publish log) merged as #877; task 3's front end is PR #878. Moved from "Not Started" November 20, 2026. |
| `redis-migration-tooling` | 14/20 | Re-checked December 17, 2026: tasks 11a (`CONFIG_REDIS_MIGRATION`, default `n`), 11b (function libraries on the gateway's jobs), 11c (cluster-wide `CLIENT PAUSE`/`UNPAUSE`) and 11e (`KYTHIRA.MIGRATE SECRET`, passwords sealed in the catalog under KMS) are built; 11d (the rest of the path test cases) is next; task 9's container scenario is built and open until 11b and 11d. The gaps below are now tasks 11a-11e (build switch, functions on gateway jobs, `CLIENT PAUSE`, the rest of the path test cases, KMS-sealed secrets in the catalog), added at Clark's request. Phase A tasks 1-8, 10 and 11 are built (tasks 6-8 and 10-11 in PRs #1215-#1239, some still landing); task 9 (the migration path container tests, Docker and rootless Podman) is open, and so is phase B (tasks 12-16, cluster membership). `doc/redis-migration.md` is the operator's guide. The real-cloud bundle (`redis-migration-interop.yml`) waits for Clark's go and a re-run of the interop role's `provision-role.sh`. Gaps: no `CONFIG_REDIS_MIGRATION` switch (Requirement 16.1), the gateway's import and copy jobs leave function libraries (the tool carries them), and Kythira has no `CLIENT PAUSE`. Earlier note: Moved from "Not Started" November 20, 2026: task 1, the whole-file RDB codec, merged as #887; task 2 (key writer and job state) is next. Written November 17, 2026, at Clark's request ("Add another spec for migration tooling"). Moves data between real Redis (Redis OSS, Valkey, ElastiCache, MemoryDB) and Kythira in both directions. Phase A (tasks 1-11): RDB file import and export (including ElastiCache/MemoryDB backups through S3), Kythira as a replica of a Redis primary (`REPLICAOF`/`PSYNC`) and as a primary for a Redis replica (per-group change feeds), and bulk copy with a notification-driven final pass for managed services that block replication; jobs run on front ends or a `migration` role and move between them; verification, runbooks with rollback, path tests both ways. Phase B (tasks 12-16): Kythira joins a self-managed Redis Cluster as a member on the cluster bus and moves slots in and out with `MIGRATING`/`IMPORTING`/`ASK`, pinned to tested Redis and Valkey versions. |
| `multi-raft-load-buckets` | 7/9 | Moved from "Not Started" and re-checked November 30, 2026: tasks 1-7 merged as #935, #936 and #937 (November 27-30); task 8 (measure) is open PR #938, and 9 (documentation) follows it. Earlier note: Written November 19, 2026 (priority item BC), from a follow-up an earlier spec named and left out. Spec only; building it needs Clark's go. TiKV RFC 0082-style sub-shard load buckets (`multi-raft` open question 4, Phase 9): leader-local, never replicated counters whose boundaries come from `suggest_split_keys` or a traffic reservoir, giving the load split a faster first guess. `shard_stats` gains fields only at its end, so existing policies do not change. |

`grpc-transport` came off this table August 12, 2026, now 13/13 (67/67
checkboxes). The row's long-standing findings are preserved in its
`tasks.md`: Tasks 1–12 were CI-verified all along (`grpc` is an
unconditional `vcpkg.json` dependency, so all three `grpc_*` test binaries
pass on every `Build & Test` leg — nothing in `ci.yml` names gRPC, which is
why that went unnoticed); the two Task 13 negative-configuration probes
were verified August 10 (graceful degradation via
`-DCMAKE_DISABLE_FIND_PACKAGE_gRPC=ON` with the target count dropping
518 → 505, and the strict-mode failure firing on exactly the condition it
names — that control run's own `CONFIG_POCO_DISCOVERY=y` stop is what led
to the Kconfig entry under "Known Follow-ups"); and the last item, Task
13.4's performance sanity pass, was measured August 12 by adding gRPC as a
fourth row to `examples/raft/http_transport_comparison_benchmark.cpp`
(guarded by `KYTHIRA_BENCH_HAS_GRPC`). Headline numbers, full tables in
`doc/http_transport_performance_comparison.md` `## gRPC`: small
RequestVote ping-pong 3,349 ops/sec p50 228µs (about half of
Beast/Proxygen on the same run — a single-connection serialized ping-pong
is near gRPC's worst case); 1 MiB `install_snapshot` **657 ops/sec p50
1.4ms against the HTTP transports' 27–35 ops/sec** — ~19–24x, structural
rather than noise, because the HTTP paths JSON-encode the byte vector
while gRPC ships a protobuf `bytes` field.

`boost-beast-http-transport` and `proxygen-http-transport` both reached full
completion (18/18 and 17/17) on July 30, 2026 via
[PR #117](https://github.com/bit63-org/kythira/pull/117) and its immediate
follow-up commit (a second ThreadSanitizer pass against Beast's newly-split
test binaries caught four further real data races); both are off this
table entirely now. See `doc/CHANGELOG.md` for those entries.

`cbor-rpc-serializer` is likewise off this table, now 49/49. The two items
this row previously listed as outstanding optional follow-ups both exist:
the usage example is `examples/cbor_serializer_example.cpp`, and the
end-to-end CoAP sanity check (Task 10.3) is
`tests/coap_cbor_end_to_end_test.cpp`, registered via `add_network_test` and
exercising a real `coap_server`/`coap_client` pair over a live socket rather
than a stubbed payload cycle. Both had landed while this row still read
45/49 — an instance of exactly the drift the note below warns about, found
by checking the tree rather than the status header.

`gcp-cloud-services` is off this table too, now 13/13. The row's last open
item was exercising the real-GCE/real-CAS integration tests against **live**
GCP; both suites have since run against a real project with Workload Identity
Federation credentials provisioned by `scripts/ci-cloud-credentials/gcp/` —
`gcp_quorum_manager_real_gce_test` passes 11/11 and
`gcp_privateca_provider_real_test` passes while provisioning and tearing down
its own CA pool, with a post-run audit showing no leaked instances, disks,
MIGs, or CA pools. That first live run is what surfaced the three defects
fixed alongside it: a bare network short name rejected by `instances.insert`,
the CAS suite silently skipping while CTest reported the skip as a pass, and
`provision_timeout_cleanup` never timing out while leaking its instance.

`ion-rpc-serializer` is off this table too, now 45/45. The row's last open
items were task 9's final validation (9.1-9.4) — never actually run,
because the opt-in `ion` vcpkg feature had never actually been built: the
overlay portfile's `SHA512` was a `0` placeholder, so `ion_rpc_serializer`
had only ever been validated against a hand-written `ion-c` API stub
(`-fsyntax-only`), not the real library. Actually installing `ion-c` and
building the real `ion_*` test targets against it surfaced four genuine
bugs — three of them in `ion-c` itself, not this codebase (a `git describe`
version-generation fallback ion-c's own build lacks, a CMake config
filename-casing mismatch, a missing `DECNUMDIGITS` propagation, and —
the notable one — `ion-c`'s own `ASSERT()` macro spinning forever under
`-DNDEBUG` instead of no-op'ing, a real hang on malformed/truncated input
found by this spec's own "never crashes" property test). All fixed (three
vcpkg overlay-port patches plus one `CMakeLists.txt` fix); all 6 `ion_*`
CTest binaries now pass, including a new end-to-end test
(`tests/ion_http_coap_end_to_end_test.cpp`, task 9.4) driving a real
RequestVote/AppendEntries/InstallSnapshot cycle over both HTTP and CoAP.
See `.kiro/specs/ion-rpc-serializer/tasks.md`'s own "Known Follow-ups" for
the full accounting.

**A note on how this table stays honest**: `proxygen-http-transport/tasks.md`
was found, in the same week, drifted in *both* directions in turn — first
saying "Not Started (0/17)" after the feature had actually been fully
implemented, then (after a reconciliation pass) undercounting real gaps in
Tasks 12-15 that a same-day CI run then closed for real. Prefer
re-verifying a spec's `tasks.md` against its actual `include/`/`tests/`
files and a real CI run over trusting either a stale status header or an
unverified completion claim.

---

## Known Follow-ups

- **The `aws` KMS provider takes credentials only from three environment
  variables, read once at start; it should use the AWS SDK's credential
  chain.** Found November 20, 2026, in the real-S3 run of Kinesis channel
  encryption (PR #926). A node started with `AWS_PROFILE=personal` delivered
  plain and SSE-KMS channels to S3 fine, but every envelope-encrypted
  delivery failed with `KMS refused a data key under
  alias/kythira-channel-rc: No AWS credentials for KMS.` Exporting the
  profile's keys as `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` and
  restarting fixed it, with no other change.
  - **Cause.** `aws_kms_provider` (`include/raft/kms_key_provider_aws.hpp`)
    signs with whatever its `_credentials` callback returns. Every caller
    fills that callback from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and
    `AWS_SESSION_TOKEN`, captured once when the provider is built:
    `include/raft/raft_log_kms.hpp` (Raft log encryption),
    `services/dynamodb/include/kythira/dynamodb/table_key_providers.hpp`,
    `services/hsm/cmd/hsm_node/hsm_module.hpp` (the `aws-kms` share sealer)
    and `services/kinesis/cmd/kinesis_gateway_node/kinesis_module.hpp`.
    The S3 paths in the same daemons (Kinesis tiering and channel delivery,
    `tier_s3.cpp`) use the SDK's default chain, so one configuration can
    reach S3 and still fail at KMS.
  - **What breaks.** Shared config and credentials files (`AWS_PROFILE`,
    SSO, `credential_process`), web identity (EKS IRSA, GitHub OIDC), ECS
    task roles and EC2 instance roles through IMDS: no node on AWS can use
    its own role for KMS. Even env credentials go stale: a session token is
    captured at start and never refreshed, so KMS calls fail once a
    temporary credential expires, while S3 calls, refreshed by the SDK,
    keep working.
  - **Fix.** Build the callback from
    `Aws::Auth::DefaultAWSCredentialsProviderChain` (or the provider the
    daemon already uses for S3), called on each request, wherever the AWS
    SDK is linked; the chain caches and refreshes itself. Keep the
    environment as the fallback for builds without the SDK, and say in
    `--help` which one the build uses. Add a test that a
    profile-only environment reaches KMS, and one that a rotated credential
    is picked up without a restart.

- **Deferred work that lived only in completed specs — collected October 4–6,
  2026.** Recorded as deferred inside specs whose boxes are all ticked, with
  no entry in this file until now. Each was checked against `main`; none is
  a regression, and several are optional by their spec's own account.
  - ~~**The alternate CoAP backends build in CI on x64 only.**~~ Done:
    the `alt-coap-backends` job runs on x64 and arm64 (PR #575, merged
    October 19, 2026; arm64 runs every `coap_*` suite with no
    arm64-specific change).
    It runs both backends' real suites, which is what
    `coap-transport-multi-raft` task 7 was waiting on (closed October 17,
    2026), and cross-backend interop is asserted for every client and
    server pair in the clear, over DTLS-PSK, over DTLS-PKI and over
    OSCORE, and between cantcoap and libnyoci over EDHOC-derived OSCORE
    (`coap_*_interop_test`, October 17, 2026). libcoap runs EDHOC outside
    CoAP, through `edhoc_transport_factory`, so it has no EDHOC peer to
    interoperate with. A 16 KiB InstallSnapshot crosses every pair in the
    clear, over DTLS-PSK and over OSCORE, now that libnyoci splits and
    reassembles Block1 (October 17, 2026). arm64 is verified too
    (`coap-transport-cantcoap` tasks.md ~213, `coap-transport-libnyoci`
    tasks.md ~355).
  - ~~**Tests that assert nothing.**~~ Done: the six property suites whose
    cases ended in a `BOOST_CHECK(true)` "Placeholder" now drive real nodes
    over the simulator: `raft_add_server_implementation_property_test.cpp`,
    `raft_remove_server_implementation_property_test.cpp`,
    `raft_election_vote_collection_implementation_property_test.cpp`,
    `raft_replication_acknowledgment_collection_property_test.cpp`,
    `raft_heartbeat_based_read_state_property_test.cpp` and
    `raft_replicate_to_followers_property_test.cpp`. They use the recording
    loggers, metrics and `cluster` harness in
    `tests/raft_membership_test_cluster.hpp` (including
    `hold_in_joint_phase()`, which keeps a change in C_old,new by isolating
    the new server and one old voter); the election suite builds its own
    leaderless `election_cluster` on the same pieces. The negative
    `network_client` `static_assert` in
    `network_concept_compliance_property_test.cpp` is enabled again.
  - ~~**No mTLS chaos scenario.**~~ Done: `docker-mtls-chaos-tests`
    (`docker/mtls-chaos-compose.yml`, `tests/docker_chaos/mtls_chaos_test.cpp`)
    runs three `chaos_node`s over mutual-TLS RPC with `ca_service`-issued
    certificates through leader crash and catch-up, and checks that
    impostors at a member's address (foreign root; own root, non-member
    name) are never replicated to. The `mtls-node1`/`mtls-node2` services in
    `docker/ca-provisioning-compose.yml` stay illustrative.
  - **Deliberately deferred multi-raft features** (`multi-raft` tasks.md
    ~758, design Phase 9): TiKV-style buckets as a load signal and
    cross-group message batching. Optional. Cross-shard transactions now
    have their own spec, `multi-raft-transactions` (October 23, 2026).
  - **NodeId tag-scan race, pool managers only** (`alibaba-cloud-services`
    tasks.md ~302 and its sibling cloud specs): a deposed leader finishing a
    provision and its successor can pick the same numeric id. Leader-side
    pending-provision tracking is per leader and cannot close it. Docker,
    Azure VM and EC2 now claim the id at create time (a name the platform
    will not reuse, or a ClientToken derived from the id) and move on when
    it is taken; GCP draws random ids. **EC2's ClientToken is not enough on
    its own**: AWS scopes ClientToken idempotency to the Availability Zone
    when the launch names a subnet, so a holder in one AZ and a manager
    launching in another with the same token both get instances. The live
    collision case found this on October 23, 2026 (run 39871773330, x64);
    PR #606 checks the cluster's instances for the token before and after
    launch, and the lower instance id wins a cross-AZ race. Run 39952064272
    passed the case live the same day. The pool managers (ASG, VMSS, OCI
    instance pool, Alibaba ESS) tag after launch with no arbiter, so a short
    window remains there; the Raft guard against an existing voter's id
    keeps it a wasted provision. `cloud-composite-node-ids` removes it in
    composite mode, every manager's default since October 16, 2026;
    it remains in numeric mode (`<std::uint64_t>`).
  - **Named follow-up specs never written** (optional): a remote ccache
    backend (`ccache-adoption` tasks.md ~349). (AMI retention automation,
    the other one, is `.kiro/specs/ca-cluster-node-ami-retention/`, done
    7/7 and live since November 26, 2026.)
  - **Checkbox bookkeeping owed in the specs themselves**, so the next audit
    does not rediscover it: `stdexec-future-backend`'s
    header, which still says "not yet merged into `main`"; and
    `cloud-object-persistence` 15.3, a firm "decided no" that is marked
    `[~]` (blocked) rather than closed.

- **`gcp_privateca_provider_real_test` fails on a 403 whose message names the
  wrong cause — FIXED September 29, 2026 (run
  [36641225368](https://github.com/bit63-org/kythira/actions/runs/36641225368)).
  The cause was gRPC C-core's `UrlExternalAccountCredentials` folding the
  token URL's query string into the URI *path*, so `audience` and
  `api-version` never reached GitHub's token endpoint. Patched in
  `vcpkg-overlays/grpc/` (README there), reported upstream as
  grpc/grpc#43556. One success so far and `skipped` since, so treat it as
  awaiting a second data point, not as proven by a quiet period.**
  - **The header hypothesis below was REFUTED too.** It said gRPC's fetcher
    drops `credential_source.headers`, so the request arrives with no
    `Authorization`. `probe-id-token.sh`'s control for exactly that request
    returns **401**, not the **403** under investigation, so gRPC was sending
    a credential. Control B (no `api-version` Accept header) did not
    reproduce the failure either. Control C, a curl replay of the credential
    file's own URL and headers, got **200**, which cleared the configuration
    and put the fault inside gRPC's request construction. Five hypotheses
    died in all (billing, token lifetime, dropped headers, the Accept header,
    a malformed credential file); the overlay README lists them.
  - The original entry follows, unchanged, as the record of how it was
    narrowed down. Its "live hypothesis" and "if confirmed, the fix" bullets
    are superseded by the two above.

  **Original entry (token-lifetime theory REFUTED September 24, 2026; the
  split is gRPC vs REST).** Every scheduled real-cloud run since the September 14, 2026
  one has died here, seconds into the step, with:

        external_account_credentials.cc:394] Fetch external account
        credentials access token: UNAVAILABLE: ... status 403
        {"source":"actions-run-service",
         "errorMessage":"runner does not have permissions to generate id token"}

  - **The message invites a fix that is already in place.** It reads as a
    missing `permissions: id-token: write`; the `gcp` job grants it, and the
    same credentials had succeeded twice in the preceding minutes of the same
    job. Two fixes derived from reading this line have now failed, which is
    why the next step is a measurement and not a third one.
  - **What the step timings measure.** Both failures land ~85 minutes after
    *job start*, not after the `auth` step:

    | run | job start | privateca failed | offset |
    |---|---|---|---|
    | [34841010171](https://github.com/bit63-org/kythira/actions/runs/34841010171) | 11:59:46Z | 13:24:55Z | 85m09s |
    | [35762998560](https://github.com/bit63-org/kythira/actions/runs/35762998560) | 17:49:13Z | 19:14:12Z | 84m59s |

    The successes bound it from below in the same two runs: the GCS bundle
    exchanged at 68m50s and passed, and the quorum-manager bundle exchanged at
    ~69m40s and passed. **Treat the ten-second agreement with care** — the
    build is sccache-warm and took nearly the same time in both runs, so these
    are not two independent samples of a boundary. They are two samples that
    the boundary lies between ~70 and ~85 minutes.
  - **Why re-authenticating did not help.** `google-github-actions/auth`
    rewrites the credential file, but that file's `credential_source` carries
    `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, which the runner sets once at job start
    and which no action can refresh. The re-auth step added for this took one
    second and never exchanged anything, so its success was never evidence.
  - **That hypothesis is now REFUTED — measured, September 24, 2026, run
    [36035268163](https://github.com/bit63-org/kythira/actions/runs/36035268163).**
    It was that `ACTIONS_ID_TOKEN_REQUEST_TOKEN` has a lifetime measured from
    job start. The probes killed it outright. In the **same second**
    (epoch 1790276266 = 18:57:46Z):

    | caller | result |
    |---|---|
    | `probe-id-token.sh` | **HTTP 200**, ID token minted |
    | `gcp_privateca_provider_real_test` | **403**, same wording as always |

    And the request token was nowhere near death: `iat` 17:34:40Z, `exp`
    23:44:40Z — a **370-minute** total lifetime with **286 minutes
    remaining**. Not 85 minutes, and not expiring. Three sessions of
    time-based reasoning are closed: **the clock has nothing to do with it.**

  - **What the same run shows instead: the split is by TRANSPORT.** Three
    bundles, one job, one credential file, minutes apart:

    | bundle | transport | result |
    |---|---|---|
    | object-persistence (GCS) | REST | passed |
    | quorum-manager (Compute) | REST | passed |
    | **privateca (CAS)** | **gRPC** | **failed** |

    The error surfaces in `external_account_credentials.cc` preceded by an
    `absl::InitializeLog` warning — that is **gRPC C-core's own** external-
    account implementation, a different code path from the one
    google-cloud-cpp's REST clients use. `doc/TODO.md` already recorded that
    "PrivateCA is gRPC-backed"; nobody had connected it to this.

  - **The live hypothesis, stated as one.** gRPC's fetcher does not send the
    `credential_source.headers` that `google-github-actions/auth` writes into
    the credential file — the `Authorization: Bearer <request token>` line.
    An unauthenticated request to that endpoint is refused with exactly
    "runner does not have permissions to generate id token", which is why the
    message has misled three times: it *is* a permissions problem, just not
    the job's. The request arrives carrying nothing.

    **Unconfirmed.** `probe-id-token.sh` now issues the same request with the
    header removed, as a control. If its body matches the privateca failure's
    word for word, the mechanism is settled.

  - **If confirmed, the fix is not a permission change.** Mint the ID token
    in the job (curl, as the probe already does), write it to a file, and
    point the external-account config's `credential_source` at that **file**
    rather than a URL — gRPC handles file sources. Do not re-grant
    `id-token: write`; it has been granted the whole time.

  - **Note also: the minted ID token lives 300 seconds.** Short, and
    previously unrecorded. It is not the cause here, but any future caching
    of that token must respect five minutes.
  - **Now instrumented rather than argued.**
    `scripts/ci-cloud-credentials/gcp/probe-id-token.sh` runs at three points
    in the `gcp` job — job start, after the build, and between the two bundles
    — and prints the request token's own `iat`/`exp` claims and the live HTTP
    status of an exchange. It never prints a token, and never exits non-zero:
    a diagnostic that can redden a run is the failure mode this file already
    records three times. The next run of the suite answers the question with
    numbers.
  - **The decision tree written here in advance resolved to its second
    branch**, which is the reason to write one: "a probe reporting a *working*
    exchange immediately before a step that fails two seconds later exonerates
    the token entirely and moves the investigation inside the test." That is
    exactly what happened, and no fourth guess was needed to get there.

- **Alibaba Cloud refuses every ECS launch with `Forbidden.RiskControl`, and
  the account has a $0.00 balance (September 22, 2026 — open, needs an
  account-side action a human must take).** *Update October 2, 2026: launches
  succeed again — the scheduled run of September 28 and the dispatch of
  October 1 ([36936632218](https://github.com/bit63-org/kythira/actions/runs/36936632218))
  both provisioned and removed a real instance. The balance was not re-read
  for this update, so whether the account was settled or only un-flagged is
  not established; keep this entry until it is.* This is what the
  `alibaba_quorum_manager_real_test` timeout was hiding. Not a code fault, not
  a RAM permission — the code and the CI role are exonerated by the evidence
  below.
  - **What the run reported.** `provision_then_decommission_a_real_instance`
    ran 607s and threw `timed out after 604s (limit 600s) waiting for a new
    InService/Running instance`. Nothing more; the manager watched membership,
    and membership was empty every time it looked.
  - **What ESS was actually doing.** `DescribeScalingActivities` on
    `asg-t4ne1kbdhc5xbzskizxm` shows **ten** scaling activities between
    17:51:48Z and 17:59:57Z, every one `StatusCode: Failed`, each finishing in
    about nineteen seconds:

        ErrorCode:    Forbidden.RiskControl
        ErrorMessage: This operation is forbidden by Aliyun RiskControl system.
        Detail:       Fail to create Instances into scaling group(...)

    ESS was not slow. It was refused, ten times, and retried until the
    manager's deadline expired.
  - **When it started.** The most recent *successful* `Add` activity on that
    group is `2026-09-21T13:52:14Z`. The block began between then and
    `2026-09-22T17:51Z`.
  - **The likely trigger, measured but not proven.** `QueryAccountBalance`
    returns `AvailableAmount 0.00`, `AvailableCashAmount 0.00`,
    `CreditAmount 0.00`, `QuotaLimit 0.00` (USD), while the 2026-09 bill shows
    `PretaxAmount 37.21` accrued. An account with nothing to pay with is a
    standard RiskControl trigger. **RiskControl does not expose its reason
    through the API**, so confirming this needs the console or a ticket — do
    not record it as proven until someone has looked.
  - **The leak and this are probably the same event.** The five leaked ECS
    instances (oldest 29 days, ~75 instance-days) are the obvious source of
    that $37.21. If so the August teardown bug did not merely cost money — it
    drained the account and thereby disabled the Alibaba suite, which is a
    considerably more expensive consequence than the bill.
  - **What to do.** A human with console access must settle the balance and/or
    clear the RiskControl flag on the Alibaba Cloud account, the same shape of
    blocker as the Azure `lowPriorityCores` quota and the Alibaba Managed
    Service for Prometheus activation. Until then the `ess-quorum` bundle
    cannot pass, and its failure is not a regression in this repository.
  - **The blindness is fixed even if the account is not.** `provision_node`
    now calls `DescribeScalingActivities` on timeout and puts the ESS
    `ErrorCode`/`ErrorMessage` in the exception, alongside whether any *new*
    instance appeared at all. A refused launch and a slow one need opposite
    responses and used to be indistinguishable — which is how this took a
    month and a manual API call to find.

- **`membership_change_leader_crash_property_test` fails under CPU
  contention on the boost leg — FIXED October 1, 2026 (`b050a33`).**
  `make_fast_config()` now scales the election, heartbeat and RPC timings by
  `KYTHIRA_TEST_TIMEOUT_SCALE`, as the `wait_until` deadlines already were.
  The waits were never the problem: unscaled 80-160 ms election timeouts
  raced their own round trips on a loaded runner (5 of 6 runs failed with
  30 ms simulated latency; scaled, 6 of 6 passed). The test's own comment
  above `make_fast_config()` has the measurement. The "fix the margins"
  advice below is superseded by that, and the `broken_promise` retries it
  mentions are a separate finding (PR #471). Original entry:
  REPRODUCED and diagnosed September 24, 2026. A hardcoded wall-clock margin in
  `cluster_survives_leader_crash_during_add`, not a consensus defect; details
  and the reproduction recipe below. Originally filed September 22 as a
  masked three-in-a-row red. Run
  [35669336095](https://github.com/bit63-org/kythira/actions/runs/35669336095),
  job `Full suite (boost future backend)`, commit `3315822`, test 178.
  - **Three consecutive failures, not a blip.** That job runs `ctest
    --repeat until-pass:3`, so the test was attempted three times and failed
    every time before the step reported it. Anything describing this as an
    occasional flake has to account for that.
  - **It is masked, which is why it needs an entry rather than a re-run.**
    The failure was never retried on `3315822`; the next commit, `eb777c2`,
    went green on its own run, so the workflow history reads as recovered
    and nothing points at the failing commit any more. It was found by
    reading logs during an unrelated investigation, which is the same way
    the Alibaba leak surfaced, and is not a repeatable process.
  - **Not previously tracked.** The name appears once in this file, inside
    the July 2026 Folly-decoupling entry, where boost was recorded as
    245/247 with this test "confirmed flaky rather than a regression by 4
    clean standalone reruns immediately after". That was an aside in an
    entry about something else; two months later it is still failing and
    still has no owner.
  - **It is the second boost-leg instability, and that matters more than
    either alone.** `raft_commit_implies_replication_property_test` is
    already tracked below as 13/25 to 19/25 clean under boost depending on
    machine load. Two independent flaky tests on one leg is what makes a red
    there cheap to wave through, which is the condition under which a real
    regression gets absorbed.
  - **REPRODUCED September 24, 2026, and it is a timing sensitivity, not a
    Raft defect.** Built `3315822` in a worktree under the CI boost
    configuration (`g++-13`, Release, `ci_full_defconfig`,
    `KYTHIRA_TEST_TIMEOUT_SCALE=4`), backend confirmed both from
    `CMakeCache.txt` and from the binary itself (11,472 boost future/fiber
    symbols, zero folly).

    | condition | result |
    |---|---|
    | 12 runs, serial, idle machine | **12 passed, 0 failed** |
    | 12 runs, 4 concurrent on a 4-core box | **8 passed, 4 failed** |

    **Contention is the missing variable**, which is why every earlier
    standalone rerun looked clean and why the CI red was waved through.

  - **The failure signature matches CI exactly.** All four local failures and
    all three of CI's `--repeat until-pass:3` attempts (run
    [35669336095](https://github.com/bit63-org/kythira/actions/runs/35669336095),
    job `Full suite (boost future backend)`) fail the same two assertions in
    the same case:

        cpp(248): ... "cluster_survives_leader_crash_during_add":
                  no new leader elected after L1 crash
        cpp(282): ... "cluster_survives_leader_crash_during_add":
                  surviving cluster could not commit a command after leader crash

    One bug, not several. The 282 failure is a consequence of the 248 one.

  - **The mechanism is a hardcoded wall-clock margin.** The case sleeps
    `cfg._election_timeout_max + 20ms` and, per its own comment, "250ms after
    each drive call to let the callback run and become_leader()". Under CPU
    contention the election callback does not get scheduled inside those
    margins, no leader is elected, and the commit assertion falls over
    behind it. **Fix the margins or make the wait adaptive** — do not go
    looking for a consensus bug.

  - **Separately, and worth its own look: the test absorbs ~355 retries per
    run, every one the same boost error.** `The associated promise has been
    destructed prior to the associated state becoming ready` — a boost
    `broken_promise` — 97% of them on `append_entries`. Correlating the
    logged attempt number against the backoff delay shows the genuine ladder
    reaches **attempt 4 against a cap of 5** (`error_handler.hpp`
    `append_entries` policy), roughly 47 times per run. That is one retry of
    headroom, routinely. It is not the proximate cause of the two assertions
    above, but a backend that manufactures a `broken_promise` on nearly every
    `append_entries` is its own finding. Related: the `_stop_flag` pattern
    narrows the async-callback use-after-free window without closing it.

    **RESOLVED October 4, 2026: the backend was mislabelling, not
    manufacturing, failures.** The boost backend's Future-returning
    (flattening) `thenValue`/`thenTry`/`thenError` let an exception thrown
    by the callback unwind out of the boost continuation, dropping the
    bridge promise, so the caller got `broken_promise` instead of the
    callback's exception. `simulator_network_client` throws
    `network_exception("Failed to send ... RPC")` from exactly such a
    callback when the simulator has no route to the target. After the fix
    (`detail::flatten_into` in `future_boost.hpp`) the same run logs 0
    `broken_promise` and ~360 `Failed to send AppendEntries/RequestVote/
    RequestPreVote RPC` -- the survivors retrying the crashed node1, which
    the test removes from the topology. Those retries are expected; the
    Folly backend already reported them under their real message.

  - **Beware log-derived statistics from this test.** Its threads write to
    stderr unsynchronised, so lines splice: the raw logs appear to contain
    `Retry attempt 13` and `Retry attempt 2026`. Both are corruption — the
    "13" carried a 105ms delay, which is attempt *1* plus jitter, and "2026"
    is a spliced timestamp. Any count taken from these logs must be
    cross-checked against something internally consistent, as the delay
    column was used here.

- **RETAKEN, September 21-22, 2026 — seven c6i runs, and the sweep now says
  one thing it could never say before.** Data in
  `doc/data/tier-e-shape-2/sweep-c6i-retake-*`. Results and what they do and
  do not license are at the end of this entry; the original statement of the
  problem follows first, because the reasoning in it is what the retake was
  designed against.

  **Shape 2 on `c6i.2xlarge` — the placement sweep has to be retaken, and
  repeated (September 3, 2026).** Everything in
  `doc/data/tier-e-shape-2/` on `c5.2xlarge` compares provisionings: the
  single-AZ row repeated with nothing changed returned 573.0 ops/sec against
  1037.9, both "stable", and the Tier C arm on a same-model driver moved 17%.
  On c6i (uniform Xeon 8375C in two provisionings out of two) the same
  configuration returned 1461.0 write and 1724.8 `read-local`. What that
  leaves, in the order it should be done:
  1. **Repeat the c6i single-AZ write row.** Two provisionings of uniform
     hardware establish that the *draw* is uniform, not that the row comes
     back; until a repeat lands inside the spread rule, 1461.0 is one sample.
  2. **c6i cross-AZ and cluster-group rows**, each repeated. Only then is
     "a network costs N%" a statement about the network.
  3. **Tier D on c6i, and durable Tier E with a real warm-up.** The c5
     durable Tier E row (217.6, UNSTABLE 13.4%) is a first-window effect —
     247 then 214–225 — and `multi_raft_bench` has `--warmup N` (default 50,
     discarded before each window) but `scripts/perf-cloud/run-aws-shape-2.sh`
     does not pass it through. Add the pass-through before reading anything
     into that row. Tier D's 176.7 is about the volume: three logs on one gp3
     root serialise their barriers, and IOPS is gp3's stated baseline, not a
     measurement (Requirement 8.2 leaves the host uninstrumented).
  4. **Never set a c6i row beside a c5 row**, and treat "spread ≤10%" as a
     statement about eleven windows of one run, not about the row — that rule
     let two runs 45% apart both pass.
  The task-11 response-driven-pacing reading (4.39/4.18 round trips) is
  withdrawn, not refuted: restoring it needs this sweep, with repeats, and an
  origin that does not share CPU with the hosts.

  ### What the retake found (September 22, 2026)

  Seven runs, `c6i.2xlarge`, us-east-1, identical workload throughout (400
  operations, 4 in flight, 11 repetitions, 4 groups, 128 B, 2 ms tick,
  cpp-httplib) so that placement and durability are the only swept axes. Every
  run carries a **Tier C arm** — all processes on one instance over loopback —
  which is what makes the rest of this readable.

  | condition | n | Tier E | Tier C | E/C | RTT |
  | --- | ---: | ---: | ---: | ---: | ---: |
  | cluster | 2 | 1815.2, 1480.1 | 1647.0, 1637.9 | **0.904-1.102** | 101-125 us |
  | single-az | 1* | 994.3 | 1295.0 | 0.768 | 136 us |
  | multi-az | 2 | 1014.2, 940.3 | 1460.5, 1462.0 | **0.643-0.694** | 427-468 us |
  | durable (file-barrier) | 1 | 225.1 | 227.1 | 0.991 | — |

  \* a second single-AZ observation exists (1618.9, September 21) but has no
  Tier C arm and cannot enter the normalised column. See "the flag that is not
  in `run.json`" below.

  **1. The machine is not the variable, and that is established rather than
  assumed.** Across repeats the Tier C arm holds to **0.10%** (multi-az) and
  **0.55%** (cluster) while Tier E moves **7.3%** and **18.5%**. Every "we
  drew a slower box" explanation for this sweep's irreproducibility is
  therefore dead. That is what the arm buys.

  **2. E/C localises the variance; it does NOT cancel it.** Because Tier C is
  nearly constant, the ratio inherits Tier E's swing almost exactly (cluster
  E/C moved 18.0% while its machine moved 0.55%). Do not treat E/C as a
  correction factor — it is a diagnostic that says *where* the noise is, and
  the answer is the network/multi-machine layer.

  **3. THE ONE PLACEMENT CLAIM THIS SWEEP SUPPORTS: a cluster placement group
  beats three availability zones, and the ranges do not overlap.** Cluster's
  worst normalised row (0.904) still exceeds multi-AZ's best (0.694) by 30%,
  across two repeats each with the machine controlled. RTT agrees in
  direction, 101-125 us against 427-468. **This is the first placement
  statement in this project's history that is not confounded by hardware
  draw**, and it is the claim c5 could never support.

  **4. What it does NOT support: anything finer.** Single-AZ sits between the
  two at 0.768, but with one normalised sample and a within-condition swing of
  up to 18.5%, a band around it reaches both cluster's floor and multi-AZ's
  ceiling. **Single-AZ is unresolved against either.** Note also that its raw
  Tier E across three runs is 1461.0 / 1618.9 / 994.3 — a 63% spread — so the
  September 3 -> 21 repeat's failure to reproduce (+10.81%) is unremarkable
  next to the condition's own variability. A plausible mechanism, offered as a
  hypothesis and not a finding: a cluster placement group *constrains*
  proximity and its RTT is correspondingly tight, while plain single-AZ
  constrains nothing inside the zone. RTT does **not** predict throughput
  within single-AZ (194 us gave 1461, 136 us gave 994), so the mechanism is
  unproven.

  **5. Tier C tracks placement type: 1295 (single-az), ~1461 (multi-az), ~1640
  (cluster), a 27% range.** The arm runs entirely on one instance, so this says
  the placement strategy influences *which hardware you are given*, not merely
  how far apart it is. Worth knowing before reading any raw Tier E number
  across placements.

  **6. The durable row's instability WAS a first-window effect, in the
  predicted direction.** Item 3 above asked for the `--warmup` pass-through
  before anything was read into the c5 row (217.6 ops/sec, UNSTABLE at 13.44%
  spread, warm-up 50). With a full window discarded (`--warmup 400`) the same
  configuration is **225.1 ops/sec, stable, spread 3.14%** — the spread
  collapses 4.3x while the headline moves 3.4%. The caveat rule 4 demands: the
  hardware changed too, so the stabilisation is not attributable to the
  warm-up *alone*; what makes it more than suggestive is that only the spread
  moved. Its **E/C is 0.991** — the durable row performs the same whether the
  hosts are on three machines or one, because it is fsync-bound and the
  network is irrelevant to it. Tier C durable 227.1 against Tier C memory
  1295-1647 puts the fsync cost at roughly **6x**.

  **7. Requirement 4.5's ratio constant is wrong, now with three more
  witnesses.** Genuinely separate machines read 2.19x, 2.40x and 4.51x their
  own loopback and were labelled "container-shaped"; only the three-AZ runs
  (10.17x) tripped "multi-machine". The instrument is good and the constant is
  mis-set, exactly as `multi-machine-placement` already recorded.
  **Fixed October 15, 2026:** `run-aws-shape-2.sh` now takes the verdict
  from whether node 1 and node 2 are the same instance, which it knows, and
  keeps the ratio on the row as a measurement only. Rows recorded before
  the fix still carry the old label.

  **The task-11 pacing reading is still withdrawn.** A differential estimate
  (delta-p50 / delta-RTT) looked clean on the two single-AZ c6i rows at 2.00
  round trips, and it does not survive contact with the rest: across all rows
  p50 and RTT are not monotonically related at all.

  ### Two method notes that cost real runs

  - **The SSH CIDR must be derived per run, not once.** This box's egress
    moved mid-sweep from an AirVPN exit to the WAN, the security group still
    admitted the old address, and two runs died with "sshd never answered
    within 300s". Both tore down clean; the cost was ~$0.30 and the wall
    clock. Derive it before every run.
  - **`run.json`'s workload block does not capture every flag that shaped the
    row.** The September 3 rows were taken with `--also-tier-c`; that flag
    appears in the output only as `tier_c_comparison_taken: true`, outside the
    workload block, and reconstructing the invocation from the workload block
    alone silently drops the Tier C arm. The September 21 run lost its arm
    exactly that way and cannot enter the normalised comparison. **Read
    `tier_c_comparison_taken` when reproducing a row.**

  ### Retake 4 (October 28, 2026): the owed single-AZ arm, on new binaries

  Data in `doc/data/tier-e-shape-2/sweep-c6i-retake-single-az-4`. Same
  workload as retake 3 down to the warm-up (50), same instance type, every
  instance a Xeon 8375C, `--also-tier-c` on, 0 elections in either arm.

  | condition | n | Tier E | Tier C | E/C | RTT | binaries |
  | --- | ---: | ---: | ---: | ---: | ---: | --- |
  | single-az (retake 3) | 1 | 994.3 | 1295.0 | 0.768 | 136 us | `e4a0c51` |
  | single-az (retake 4) | 1 | **2290.7** | **2120.1** | **1.080** | 141 us | `e9f8b8e` |

  Spreads 2.6% (E) and 1.9% (C), both stable; the Tier C arm also printed
  "machine was not quiet at start". Median-run p50 fell from 4754 us to
  1649 us in Tier E and from 2894 us to 1838 us in Tier C.

  **This row does NOT complete the three-way ordering, and must not be set
  beside the September rows.** Retake 3's binaries were built from
  `e4a0c51` (September 13); retake 4's from `e9f8b8e`, 562 commits later.
  Those include per-peer `cpp_httplib_client` connection pooling
  (`eef22bc1`), skipping up-to-date followers on the multi-raft tick
  (`026d73e0`), bounded server workers (`7946f772`) and a dozen Raft
  correctness fixes on the commit path. The machine did not change (Tier C
  on the same CPU model moved +64%, far outside the 0.10-0.55% the arm held
  to across September repeats), so the jump is the code. The build also
  differed: the controlling machine moved to Ubuntu 26.04, whose glibc 2.43
  binaries do not start on the 24.04 AMI, so these were built in an
  `ubuntu:24.04` container with the same g++ 14.2 and the same vcpkg
  baseline, trimmed to the ports the two binaries link.

  Rule 4 above (never set rows from different hardware side by side)
  applies with equal force to rows from different code. E/C does not rescue
  the comparison: both arms ran the new binary, but a change like
  connection pooling helps the multi-machine arm more than the loopback
  one, and Tier E now beats Tier C (1.080) where every September single-AZ
  and multi-AZ row had it the other way round. A plausible reading, offered
  as a hypothesis: with the transport overhead gone, the four processes
  sharing one 8-vCPU box in Tier C now cost more than the 141 us network
  does in Tier E. The September cluster rows (E/C 0.904-1.102) show that
  inversion was already possible.

  The verdict is now "multi-machine" (3.62x loopback) where retake 3's
  near-identical network read "container-shaped" (2.78x). That is the
  October 15 fix to item 7 above taking effect, not a network change.

  ### The ordering on current code (October 28, 2026)

  Five more runs, interleaved by placement so time-of-day drift cannot line
  up with it, on the **same binaries as retake 4** (sha256 `c05ce0a8...` /
  `f9d126ba...`, built from `e9f8b8e`, checked before every run), the same
  workload, `--also-tier-c` throughout. Data in
  `doc/data/tier-e-shape-2/sweep-c6i-e9f8b8e-*`. Every run stable in both
  arms, 0 elections, every instance a Xeon 8375C, loopback 38-39 us, audits
  clean, ~$1.50 total.

  | condition | n | Tier E | Tier C | E/C | RTT |
  | --- | ---: | ---: | ---: | ---: | ---: |
  | cluster | 2 | 2144.6, 2453.3 | 2516.0, 2196.3 | 0.852-1.117 | 82-84 us |
  | single-az | 2 | 2290.7, 2291.0 | 2120.1, 2169.7 | 1.056-1.080 | 140-141 us |
  | multi-az | 2 | 1737.8, 1758.0 | 2162.2, 2172.1 | 0.804-0.809 | 353-355 us |

  (single-az's first row is retake 4.) The `git_commit` in these five
  `run.json` files is `50297aa`, the checkout that ran the script, not the
  binaries' commit; `scripts/perf-cloud/` is identical between the two.

  **1. Multi-AZ is last, and that is now a finding on current code.** Both
  multi-AZ rows sit below both rows of either other placement in raw Tier E
  and in E/C, with Tier C pinned at 2162-2172 so the machine is not the
  variable. It costs ~24% against single-AZ, and it is the most repeatable
  condition in the sweep (1.2% apart).

  **2. Single-AZ reproduces to 0.01%** (2290.7, 2291.0), with Tier C 2.3%
  apart. That is the first Shape 2 condition ever to repeat inside its own
  window spread.

  **3. Single-AZ against cluster is UNRESOLVED, and cluster is the noisy
  one now.** Cluster's two Tier E rows (2145, 2453) bracket single-AZ's
  2291 at the same RTT. Its first run also drew a driver whose Tier C read
  2516, 16% above the median of the other five arms (2120-2196), so its E/C of 0.852 is
  partly a fast loopback machine; the second run's 1.117 is the highest
  in the table. Two runs cannot say whether cluster beats single-AZ, and
  the 140 us vs 83 us RTT gap evidently buys little at this load. Read no
  cluster number from one run.

  **4. The September ranking does not carry over.** On `e4a0c51` cluster
  beat multi-AZ by 30% normalised and single-AZ was unresolved; on
  `e9f8b8e` single-AZ is at least level with cluster. Tier E rose
  1.2-1.7x for cluster, 1.7-1.9x for multi-AZ and 2.3x for single-AZ,
  while Tier C rose 1.3-1.7x. The code changes between the two
  (connection pooling above all) shrank the per-RPC cost the network
  multiplied, which is consistent with E/C rising for single-AZ and
  multi-AZ. Placement findings are statements about a build, and the build
  belongs on the row.

  ### Still owed

  Nothing for the multi-AZ claim. A third and fourth cluster run would
  settle cluster against single-AZ (~$0.60); not scheduled, since the
  production-relevant gap (one AZ vs three) is now measured. Perf binaries
  for these runs must be built in an `ubuntu:24.04` container while the
  controlling machine is on 26.04 (glibc 2.43 binaries do not start on the
  24.04 AMI).

- **CI has never built warning-free, and the "no warnings" claim in Current
  Status is now settled — measured, attributed, and *not* fixed (September 5,
  2026).** The measurement, the per-leg counts and the false-positive
  argument are in Current Status above; this entry is only the fixable
  remainder, in descending order of value. Nothing here is a build failure
  and nothing here is urgent — the point of writing it down is that a status
  line claiming zero warnings made all 144–202 of them invisible.

  Worth fixing, in production code:
  1. ~~**`include/raft/acme_jws.hpp` — 8 sites on OpenSSL 3.0's deprecated
     low-level EC API**~~ **DONE (2026-10-04):** ported to
     `EVP_PKEY_get_bn_param` and `OSSL_PARAM_BLD` + `EVP_PKEY_fromdata`;
     golden JWK/thumbprint vectors from the old encoder pin the output.
     Original entry: (`EVP_PKEY_get1_EC_KEY`, `EC_KEY_new_by_curve_name`,
     `EC_KEY_get0_group`/`get0_public_key`,
     `EC_KEY_set_public_key_affine_coordinates`, `EVP_PKEY_set1_EC_KEY`,
     `EC_KEY_free`), reported 32 times because a warning in a header is
     re-diagnosed in every translation unit that pulls it in. These are the
     only warnings in the tree with a real migration behind them rather than
     a rename: the reader at line 175 wants `EVP_PKEY_get_bn_param` with
     `OSSL_PKEY_PARAM_EC_PUB_X`/`_Y`, and the builder at line 227 wants
     `OSSL_PARAM_BLD` plus `EVP_PKEY_fromdata`. Both paths are exercised by
     `tests/acme_jws_unit_test.cpp` and the RFC 8555 mock server in
     `tests/acme_test_server.hpp`, so the work is
     mechanical but must not be done blind —
     `include/raft/http_transport_impl.hpp:218` is the existing precedent
     for an `OPENSSL_VERSION_NUMBER >= 0x30000000L` guard if 1.1.1 support
     is ever wanted back. vcpkg currently resolves
     OpenSSL 3.6.0.
  2. ~~**`include/raft/oci_http_client.hpp:375` — `httplib::set_url_encode`**~~
     **DONE:** the call is now `set_path_encode(false)`. Original entry:
     renamed upstream to `set_path_encode` with identical semantics. One
     line, reported once per translation unit that reaches it, 14 in all.
     The cheapest 14 warnings in the tree. **DONE, October 4, 2026**: renamed
     with the cpp-httplib 0.58 bump (24c0377).

  Worth fixing, in tests:
  3. **48 × deprecated `folly::init(int*, char***, bool)`**, one per test main
     across 48 files. Upstream's replacement is the RAII `folly::Init`, so
     this is a mechanical sweep — but it is 48 files and it is the single
     largest class, so it is also the one most likely to be done badly in a
     hurry. **DONE, October 4, 2026**: all 57 fixture call sites now hold a
     `std::unique_ptr<folly::Init>` member, the pattern the rest of the tests
     already used, keeping each call's `removeFlags` argument.
  4. **66 × `-Wunused-result`**, all in `tests/`, and **63 of them are one
     idiom**: `BOOST_CHECK_THROW(f(...), some_error)` where `f` is
     `[[nodiscard]]`. The macro evaluates the expression expecting it to
     throw, so there is no value to use and the discard is correct by
     construction — this class is noise, and the fix, if one is wanted, is a
     wrapper or a `static_cast<void>` at the macro rather than 63 edits.
     **The three that are not that idiom are worth reading**, and were:
     `tests/tcp_rpc_unit_test.cpp:75` ignores `::write`'s return while
     deliberately writing a malformed 4-byte frame (a short write would make
     the test pass for the wrong reason),
     `tests/ca_test_fixture_unit_test.cpp:155` discards a
     `bootstrap_client` result used only as setup, and
     `tests/aws_ec2_peer_discovery_localstack_test.cpp:387` discards
     `await_peers`' result inside a `try` that only cares whether it threw.
     **DONE, October 4, 2026**, apart from the `tcp_rpc_unit_test` `::write`
     (open-tasks item 22, handled separately): each warning site found by
     compiling the tests against both the Boost and Folly backends now wraps
     its expression in `static_cast<void>(...)`. A redefined macro was
     rejected because `BOOST_CHECK_THROW` also takes statements, which a
     cast cannot wrap, and it would have needed an include in every file.
  5. **One clang-only `-Wswitch`**, at
     `tests/multi_raft_performance_report.cpp:150`: `tier_letter` switches
     on `deployment_tier` and handles `a_fabric` and `b_loopback`, falling
     through to `"?"` for `c_process`, `d_durable` and
     `e_multi_machine`. **Not a live defect** — every tier argument in that
     binary's catalog is `a_fabric` or `b_loopback`, so the `"?"` is
     unreachable today — but it is exactly the latent kind: the day a tier C
     row is added to the catalog, the report labels it `?` and nothing
     fails.
     **Fixed October 4, 2026:** `tier_letter` now names all five tiers.
     The `::write` in `tcp_rpc_unit_test` (item 4 above) and its two
     unchecked `::send` siblings are checked the same day.
  6. **3 × `-Wmissing-requires`** in
     `tests/folly_concept_compilation_property_test.cpp:203/205/207` — a
     comment, not a code change. `requires { kythira::try_type<T, int>; }`
     asks whether the concept-*id* is a valid expression rather than whether
     `T` satisfies it, and GCC assumes the second was meant. Here the first
     is: `test_concept_expression_wellformedness` says so in its own comment
     and its `static_assert` messages ("should be usable in SFINAE"), and it
     does catch a real failure mode — a concept with the wrong arity makes
     the expression ill-formed and the `constexpr bool` `false`. **Do not
     "fix" this by adding the second `requires`**; that silently converts
     three well-formedness checks into three satisfaction checks and changes
     what the test asserts. Say so at the site instead, since the warning
     will otherwise be re-diagnosed as a bug by the next reader.

  Not worth chasing: the 36 `-Wstringop-overflow=` and 3
  `-Wfree-nonheap-object` are GCC false positives through `std::allocator`
  inlining (argued in Current Status), and clang++-18 reports neither.

- **A transport-neutral OSCORE — RESOLVED (August 8, 2026), one day after it
  was raised.** `include/raft/oscore.hpp` now implements RFC 8613 against CoAP
  *message bytes*, so any backend can speak OSCORE regardless of which CoAP
  library it uses. The libnyoci backend does, end to end
  (`tests/coap_libnyoci_oscore_test.cpp`).

  The original entry called this an "acquire an OSCORE implementation" project
  rather than a refactor, and that was right: kythira does not implement OSCORE,
  it configures libcoap's (`oscore_provider` wraps
  `coap_context_oscore_server()` and friends; there is no AES-CCM, COSE or key
  derivation anywhere else in the tree). So the work was to write RFC 8613 —
  security-context derivation, the AEAD nonce, plaintext and AAD constructions,
  OSCORE option compression, and the protect/verify procedures — on top of
  OpenSSL, plus the small CoAP codec that splits Class E options from Class U
  ones.

  What makes it trustworthy is `tests/oscore_rfc8613_vectors_test.cpp`: every
  test vector in RFC 8613 Appendix C, including the whole protected request of
  C.4 and protected response of C.7 compared byte for byte against the
  published hex. Do not change the crypto without re-running those.

  Observe, block-wise and the EDHOC bootstrap were listed here as still-open
  and have since been implemented (August 8, 2026): notifications with their
  own Partial IV verified against Appendix C.8, inner Block1/Block2 that finally
  lets a 16 KiB InstallSnapshot cross libnyoci, and a `/.well-known/edhoc`
  exchange that derives the context instead of being handed one.

  Still open:
  - **Observe at the transport level.** The OSCORE half is done, but neither
    transport exposes a subscribe API — `network_client` has no such method,
    and adding one changes the concepts.
  - **Outer block options**, needed only if a CoAP proxy is ever in the path.
  - **Algorithms other than AES-CCM-16-64-128** with HKDF-SHA-256, the
    mandatory-to-implement pair.

  DTLS still cannot go through a byte-level seam — it is a handshake plus a
  record layer, not a per-message transform — which is why the libnyoci backend
  uses libnyoci's own OpenSSL plugin for it.

- **Beast suites segfault under the stdexec future backend, and CI cannot see
  it (found August 6, 2026 — RESOLVED same day, PR #169).** The diagnosis
  below was right that no CI job covered it and wrong about where the bug
  lived: the crash was not "inside the stdexec backend", it was Beast handing
  that backend an executor of the wrong type. Three separate defects, fixed
  together:
  1. **Silent UB, not an stdexec bug.** `asio_strand_executor` derived from
     `folly::Executor` and every `async_*_kf` took a `folly::Executor*`. That
     should have been a compile error under another backend, but
     `future_continuation` requires a `via(void*)` overload,
     `folly::Executor*` converts implicitly to `void*`, and stdexec's
     `via(void*)` `static_cast`s straight to `scheduler_handle*` —
     reinterpreting a vtable pointer as a `shared_ptr`. Confirmed by
     instrumenting `via(void*)`: probe fires, fault lands at `0x1b`.
     `asio_strand_executor` is now backend-conditional (three variants with a
     `handle()` accessor, mirroring `kythira::executor_default`).
  2. **Lazy senders never started.** Once the crash was fixed the same tests
     *hung*: `server_session` built continuation chains and stored them in a
     `_pending` member, which was an attempt at backend-neutrality with the
     dependency backwards — holding a Future alive is what the *eager*
     backends don't need, and is not what the lazy one needs. Both chains now
     end in `.detach()`; `_pending` is deleted.
  3. **Two boost-backend bugs**, hidden because Beast never compiled under
     `=boost` at all: `thenError` lacked `thenValue`'s Future-flattening
     overload, and `via()` was not sticky — continuations after the first fell
     back to bare `then()`, which Boost.Thread runs on a freshly spawned
     thread, taking Beast's session state off-strand.

  Verified one host / one compiler / one build type, varying only the backend:
  folly 4/4, stdexec 8/8, boost 8/8 (twice each locally, then confirmed in CI
  by test name under both non-default backends). The `future-backend-compat`
  job now builds and runs the `beast_*` targets and asserts an exact test
  count. Original diagnosis retained below for the reasoning trail.

  Five tests fail on unmodified `main` in a
  local `build/` configured `-DKYTHIRA_DEFAULT_FUTURE_BACKEND=stdexec`:
  `beast_ssl_test`, `beast_server_test`, `beast_integration_test`,
  `beast_cross_transport_equivalence_test` and
  `three_way_http_transport_equivalence_test`. `beast_ssl_test` fails 5 runs
  out of 5 — deterministic, not flaky. Found while verifying an unrelated
  change; **confirmed pre-existing** by rebuilding from `origin/main` and
  observing an identical failure, so it is not a regression from the HTTP
  content-negotiation work (PR #167).
  - **The crash is inside the stdexec backend, not Beast.** Backtrace from a
    `main`-built binary: `SIGSEGV` in
    `stdexec::__let::__opstate<...>::__start_next()`, reached from
    `kythira::stdexec_backend::single_shot_channel<unit>::set_value()`, called
    from `async_connect_kf`'s Asio connect-completion lambda, running on an
    `io_thread_pool` thread. A second signature seen on the same binary is a
    glibc abort — `pthread_mutex_lock.c:94: assertion failed:
    mutex->__data.__owner == 0` — which together with the above reads like the
    type-erased operation state being destroyed before its completion fires.
  - **Why no CI job catches it.** `Build & Test` passes no
    `-DKYTHIRA_DEFAULT_FUTURE_BACKEND`, so it takes the `CMakeLists.txt:674`
    default, **folly**. The `[stdexec, boost]` matrix legs exist but build only
    `--target proxygen_transport_test`. So **no job anywhere runs a Beast test
    under stdexec**, and Beast's green ticks certify one backend only. Same
    shape as the recurring theme below: a check that passes without covering
    the thing it appears to cover.
  - **Supporting evidence, short of proof.** Every frame in the backtrace is
    stdexec or Asio, and CI runs the same five tests under **folly** — on both
    arm64 and x64, PR #167's run `31106119481` — where all five pass. So folly
    passes and stdexec crashes on the same sources. That comparison is
    confounded: CI also differs in architecture, OS image and compiler build,
    so it is strong support for "stdexec-specific" rather than a controlled
    result.
  - **Step 1 is therefore a clean local comparison, not a fix.** Configure a
    folly and a boost build on *this* machine, build `beast_ssl_test` in each,
    and run it — same host, same compiler, one variable. No existing build
    directory serves: `build-clang` is folly but stale (it predates the Beast
    test split and knows only `beast_transport_test`), and neither
    `build-boost` nor `build-gcp` has any Beast target built. If folly and
    boost both pass, the bug is stdexec's; if folly also fails locally, the
    environment is implicated and local-vs-CI becomes the question instead. Do
    this before reading any stdexec code.
  - Repro: `cmake -B build-stdexec -DKYTHIRA_DEFAULT_FUTURE_BACKEND=stdexec
    -DCMAKE_BUILD_TYPE=Release && cmake --build build-stdexec --target
    beast_ssl_test && ./build-stdexec/tests/beast_ssl_test`. Under `gdb -batch
    -ex run -ex "bt 25"` the trace above appears within seconds.

- **Possible improvement: split `Build & Test` into one build job feeding N
  sharded test jobs (measured August 6, 2026 — deliberately deferred, not
  started).** `Build & Test` currently builds and tests in the same job.
  Uploading the built test binaries once and fanning them out to parallel
  `ctest` shards would cut leg latency. The mechanism is ordinary `needs:` +
  `upload-artifact`/`download-artifact`; sharding is `ctest -I <k>,,<N>`.

  Measured on run `31123519182`, `Build & Test (clang++-18, arm64)`:

  | | measured |
  | --- | --- |
  | Build vs Test | test share **35.8%–57.4%** across the four legs (see per-leg table) |
  | Test binaries | 361 binaries, **7.83 GB** raw |
  | After `strip` + gzip | **~600 MB** — 12.99× measured on a 40-binary sample (731.5 MB → 56.3 MB, 9% of total bytes) |
  | Linkage | statically linked, **0** vcpkg/`$HOME` deps → portable across same-image runners |
  | ctest registry | 12 × `CTestTestfile.cmake`, **204 KB** |
  | Fixture staging | **none** — 0 `WORKING_DIRECTORY`/`configure_file`/`file(COPY)` in `tests/CMakeLists.txt`, plus 1 MB of data files |

  That last row is what usually kills this pattern and it is clean here: the
  shippable payload is binaries + 204 KB + 1 MB.

  Per-leg, from run `31123519182` (the whole matrix, not one leg — an earlier
  draft of this entry generalised from `clang++-18, arm64` alone and got the
  shape wrong; the legs are not alike):

  | leg | build | test | test share | projected N=4 |
  | --- | --- | --- | --- | --- |
  | g++-13, x64 | 912s | 1229s | 57.4% | 2141s → ~1304s (**−39%**) |
  | clang++-18, x64 | 991s | 553s | 35.8% | 1544s → ~1214s (−21%) |
  | g++-13, arm64 | 672s | 609s | 47.5% | 1281s → ~909s (−29%) |
  | clang++-18, arm64 | 592s | 546s | 48.0% | 1138s → ~814s (−28%) |

  **The number that matters is the critical path, not the average.** The four
  legs run in parallel, so the matrix finishes when the slowest finishes —
  `g++-13, x64` at 2141s. Sharding takes that long pole to ~1304s, so PR
  latency drops **~39%** (36 min → 21 min). Total runner minutes go 6104s →
  ~6743s (**+10%**). Projections assume ~60s strip+upload on the build job and
  ~25s download per shard.

  There is still a hard floor: no leg goes below its own build time, so ~900s
  for the slowest.

  Three gotchas specific to this repo:
  - **It multiplies per matrix cell, not across it.** Binaries are not
    portable across `x64`/`arm64` or `g++`/`clang++` stdlibs, so you need 4
    build jobs and the matrix goes 4 → 4 + 4N (20 jobs at N=4).
  - **`retention-days: 1` is mandatory, not optional.** Without it this adds
    ~600 MB per run to an artifact store currently holding 2.37 GB total.
  - **Striding ignores test cost.** The suite has long multi-process tests;
    naive `-I k,,N` leaves one shard carrying the tail while others idle.
    Cost-aware partitioning is what makes the 28% real rather than notional.

  **Why deferred.** `ctest -j$(nproc)` is already in use, so this buys
  cross-machine parallelism on top of intra-machine — a real but modest win. A
  20-minute leg was not the bottleneck on the day this was measured; a 2-hour
  Actions queue and cache pressure were, and this change *adds* ~600 MB/run of
  artifact traffic. It also does nothing about `--repeat until-pass:3` hiding
  first-attempt failures in these same jobs (see the "did the job actually do
  the work?" entry below). Revisit when leg latency is the actual complaint.

- **SUPERSEDED (September 12, 2026): the split this entry measured no longer
  exists, and the conclusion drawn from it was refuted in between.** There are
  now **zero** `key: ccache-` entries in `ci.yml` — sccache replaced ccache on
  every moved leg and its objects live in the OCI bucket, not in the Actions
  cache (`.kiro/specs/oci-build-cache/`). The 5.61 GB figure below therefore
  describes nothing. **And the premise was already wrong before that**: task 8
  of that spec re-measured the same quota and found ccache was **0.60 GiB in
  total**, not 5.61, with **94% of the ceiling being the `vcpkg_installed/`
  tree caches** that Requirement 3.3 deliberately keeps — so moving the
  compiler cache out could never have relieved the ceiling, and did not. What
  actually changed is that **eviction stopped being expensive**: a tree-cache
  miss cost 69-163 minutes of rebuilding and now costs a 4-7 minute download.
  Two of this entry's three "levers" are moot as a result; the
  `coverage-report` artifact-quota note at the end is a separate quota and has
  not been re-measured. **That note is addressed as of October 4, 2026:** the
  upload now sets `retention-days: 7`, so the store holds about a week of
  reports instead of 90 days of them.

  **The original measurement, August 6, 2026**, kept because the accounting
  method is reusable and because the numbers are what task 8 was checked
  against — `actions/cache/usage` reported **10.44 GB across 34 caches**,
  against a documented 10 GB per-repo ceiling, so GitHub was already evicting
  entries LRU. Split: **ccache 5.61 GB** (31 entries) and **vcpkg 4.83 GB**
  (3 entries). vcpkg permanently occupies ~4.8 GB, leaving
  ~5 GB for 31 ccache entries across four compiler×arch cells plus the
  backend-matrix legs — they are evicting each other, so some builds start
  cold, a plausible contributor to 25–40 minute `Build & Test` legs. Note the
  `future-backend-compat` legs now compile eight targets instead of one
  (PR #169), which adds pressure. Levers: prune stale `ccache-*` keys, narrow
  the restore-key fan-out, or scope vcpkg caching more tightly. Separately —
  and on the artifact quota, not the cache quota — `coverage-report` is
  **2.29 GB across 456 copies, 97% of all 2.37 GB of artifact storage**.

- **CI now matrices every `future_default` backend across the whole suite
  (August 7, 2026 — resolved).** `future_default<T>` resolves to one of three
  backends (`folly`, `stdexec`, `boost` — `CMakeLists.txt:676`), and **118 of
  the 390 test files** under `tests/` resolve through it. The
  `backend: [stdexec, boost]` legs used to build an explicit list of eight
  HTTP-transport targets, so **113 of those 118 had never executed under
  stdexec or boost even once** — all 40 `raft_*`, all 21 `coap_*`, plus the
  `kythira_*`, `learner_*`, `peer2peer_*` and `membership_*` suites. Two of
  three backends were certified by the HTTP transports alone.

  The legs now build the default target set — **no `--target` list at all** —
  and run the whole registered suite with the same `-LE` label exclusions
  `build-and-test` uses, so a compat leg and a Build & Test leg differ in
  exactly one variable. A derived list (`grep -l future_default tests/*.cpp`)
  would have fixed the staleness but not the premise, and would still have
  needed a source-name → test-name mapping; building everything needs neither
  and covers a test added tomorrow.

  **Results of the first run, which is the point of the whole exercise:**
  - **stdexec: 409/409 pass.** The entire suite compiles *and* passes.
  - **boost: 411/412.** The entire suite compiles; two `chaos_*` tests
    segfault. See the new follow-up below.
  - The old prediction that this would "surface *more* than the Beast bug" was
    right in kind but much smaller in degree than feared: two tests, one
    backend, both in the same suite.

  **Three things worth knowing before reading these legs' output:**
  - **The two legs legitimately register different test counts** — 412 under
    boost, 409 under stdexec. The three extras are
    `boost_future_concept_compliance_property_test`,
    `boost_future_continuation_and_collector_property_test` and
    `boost_backend_migration_guide_example_test`, which
    `tests/CMakeLists.txt:3505` registers only when the boost backend is
    enabled. Verified by diffing the two runs' actual `Test #N: <name>` sets,
    not inferred: the stdexec set is a strict subset, nothing is missing.
    `check-test-run.sh` derives its expectation per build dir, so this is
    self-consistent rather than something to special-case.
  - **Cost, measured cold:** the Build step is **~55 minutes** per leg, against
    the 4-5 minutes the old eight-target legs took warm. `timeout-minutes`
    raised 60 → 180 to match `build-and-test`. Both legs run in parallel with
    the four Build & Test legs, so they set latency only when slower. If this
    proves too expensive per-PR, move them to a nightly schedule — do **not**
    narrow the target list again, which is the change that created this hole.
  - **Neither leg is in `main`'s required status checks**, so a red one reports
    without blocking. That is deliberate and is the sanctioned ordering, but it
    is one step from the failure mode this file exists to prevent: an ignored
    red check is worth exactly as much as a green one that tests nothing.
    Whoever reads a red compat leg has to act on it or record why not.

- **Retry continuations outlived their owning `node` — a real use-after-free
  (found and fixed August 7, 2026 — resolved).** The first output of the
  widened backend matrix above, and it was not what the symptom suggested.

  **Symptom:** `chaos_state_machine_safety_test` segfaulted 3/3 in CI under
  boost, and `chaos_persistence_degradation_recovery_test` 1/3. Both passed
  under folly and stdexec on the same commit.

  **What it actually was:** not a Raft bug and not a boost-backend bug. Both
  tests *passed* — `*** No errors detected` appears in the log **before** the
  crash. The fault was in teardown. `error_handler::execute_with_retry_impl`'s
  `thenTry` continuation captured `this` with no lifetime guard, and the future
  backend runs it on a thread nothing joins (under Boost.Thread, a freshly
  spawned detached one). By the time it ran, the owning `node` had been
  destroyed by its `unique_ptr` at the end of the test, and the continuation
  read `_rng` out of the freed `error_handler` from `calculate_delay`.

  **Confirmed by AddressSanitizer, not by inference** — a `heap-use-after-free`
  naming the freed object (`node<chaos_raft_types>`, freed at
  `chaos_state_machine_safety_test.cpp:96`), the read
  (`error_handler.hpp:648`), and the thread (`boost … thread_proxy`). Worth the
  detour: gdb was useless here because each run under it took minutes and the
  crash is timing-dependent, whereas ASan caught it on the first run because it
  flags the *access*, not the crash.

  **This was latent under every backend, not just boost.** `delay()` resolves
  to a process-wide timer under all three — boost's `timer_service::instance()`
  singleton, stdexec's `global_timed_context()`, folly's `Timekeeper` — and
  none of them is tied to the owner's lifetime. Only the fault-injection tests
  generate retries at all, which is why only the chaos suite ever hit it, and
  boost's scheduling is simply what made it reproducible. Do **not** file this
  mentally under "boost is flaky".

  **Fix:** `error_handler` now carries the same
  `shared_ptr<std::atomic<bool>>` stop flag the rest of this codebase uses for
  async callbacks, and both retry continuations check it *before* touching
  `this`. `node::start()` shares its own flag with all four handlers, re-shared
  on each start so continuations pending from a previous run keep seeing the
  old flag as true.

  **The limitation that used to be here is closed for `node`'s own callbacks.**
  A stop flag is a check, and a check that passes only says the owner was alive
  a moment ago. `include/raft/async_scope.hpp` adds the missing half: a
  continuation holds a `ticket` for the duration of its body, and
  `node::stop()`'s `drain_async_continuations()` refuses new tickets and then
  waits for outstanding ones. All 18 guarded sites in `raft.hpp` plus both in
  `error_handler.hpp` take one. The drain runs **last** in every `stop()` exit
  path — after the network server is down — because draining earlier could
  block on work a later shutdown step would have completed, which would trade
  the memory bug for a shutdown hang.

  **Verified:** ASan reported on run 1 before the fix and 0/8 after; the
  plain boost binaries went from 1/3 (local) and 3/3 (CI) failing to 10/10
  clean on each of the two tests; the three `error_handler_*` suites pass and
  still exercise the full retry ladder (attempts 1→2→3 with backoff), so the
  guard does not short-circuit retries when the flag is false.



- **`simulator_network_client` continuations outlive the `NetworkSimulator`.
  Root-caused and FIXED (August 7, 2026 — closed).** The blocking "regression"
  recorded against the first attempt did not survive re-measurement; see
  *Why this was previously rejected* below, which is the more useful half of
  this entry.

  **The defect.** `NetworkNode` holds a raw `simulator_type* _simulator` and
  guards every use with `if (!_simulator)`. Nothing ever nulls that pointer, so
  the check only ever caught a node built without a simulator — never a
  simulator since destroyed, which is the case that actually crashes.
  `receive()` then calls `retrieve_message()`, whose first statement is
  `std::unique_lock lock(_mutex)` on freed memory. Confirmed by ASan: freed
  allocation is the `NetworkSimulator` the *test* owns
  (`chaos_state_machine_safety_test.cpp:36`), read at
  `include/network_simulator/simulator_impl.hpp:487`, from a
  `simulator_network_client` continuation on a boost `Future<bool>::thenValue`.

  **Why neither obvious ownership fix works.** A `shared_ptr` back-pointer
  cycles: `NetworkSimulator::_nodes` owns its nodes by `shared_ptr`. A
  `weak_ptr` needs `enable_shared_from_this`, but **roughly 130 call sites
  construct the simulator on the stack**, where `weak_from_this()` is empty and
  would silently fail every node operation in the suite. Hence `async_scope`,
  which works for either storage duration.

  **The fix, in two halves.** Neither is sufficient alone:
  1. **A ticket before the pointer.** Every `NetworkNode` method that
     dereferences `_simulator` takes an `async_scope` ticket first, and
     `~NetworkSimulator` calls `close_and_drain()` before any member is
     destroyed. This is what makes the pointer safe.
  2. **A `_closing` flag inside `retrieve_message`'s wait predicate**, set by
     the destructor with a `notify_all()` before the drain. Without it the
     drain is correct but slow: a receive parked in
     `_msg_available.wait_for(lock, timeout, pred)` holds its ticket for the
     whole caller-supplied timeout, so destroying a simulator while any node is
     waiting stalls for that timeout. A close reports to the caller as a
     `TimeoutException`, which every caller of that overload already handles.

  **Deliberately not cancelled:** the latency `sleep_for` in `route_message`
  also runs under a ticket, so a drain still waits out an in-flight `send`'s
  link latency. That is the guarantee working as intended — the call is
  genuinely running, not parked — and it is what
  `destructor_waits_for_an_in_flight_node_call` pins.

  **Verified:**

  | measurement | before | after |
  | --- | --- | --- |
  | `chaos_state_machine_safety_test`, boost + ASan | 2/30 report a UAF | **45/45 clean** |
  | all 27 `*simulator*` suites, boost | — | 27/27, ×4 (once serial, 3× at `-j4`) |
  | `network_simulator_node_lifetime_unit_test` | — | 30/30 boost, 10/10 boost + ASan |

  The new unit test was mutation-tested, and each half of the fix is caught by
  its own case: deleting `close_and_drain()` takes
  `destructor_waits_for_an_in_flight_node_call` from ~1700ms to **0ms**;
  deleting the `_closing` check from the wait predicate takes
  `destructor_cancels_a_blocked_receive` from ~0ms to **4695ms**, i.e. exactly
  the receive timeout it should have cancelled.

  **Why this was previously rejected, and why that was wrong.** The first
  attempt (`fix/simulator-node-lifetime`, `93703cf`) was backed out because
  `raft_commit_implies_replication_property_test` appeared to regress from
  24/25 to 22/35. Re-measured with the two arms **interleaved** — alternating
  binaries run-by-run so machine-load drift hits both equally — the difference
  disappears:

  | arm | clean runs | |
  | --- | --- | --- |
  | baseline (unmodified binary) | 13/25 | |
  | with the fix | 11/25 | McNemar exact *p* = 0.79, Fisher *p* = 0.78 |

  **The instrument was noisier than the effect it was used to reject.** The
  *same unmodified baseline binary* scored 19/25 in one sequential session and
  13/25 an hour later under load (*p* = 0.14) — a larger swing, at higher
  confidence, than anything separating the two arms. The original 24/25 figure
  does not reproduce at all. The lesson is not "the fix is innocent" but
  **calibrate the instrument before using a pass rate as a gate**: run the arms
  interleaved, and check baseline-against-baseline first.

  **Two hypotheses ruled out earlier and still ruled out — do not re-run:**
  - *CPU starvation.* Reproduces on a fully idle box.
  - *Mutex contention in `enter()`.* Wall-clock identical to the tenth of a
    second, and instrumenting the guard recorded **zero** refusals across full
    runs.

- **`raft_commit_implies_replication_property_test` is unstable on its own
  terms, independent of any simulator change (found August 7, 2026 — FIXED
  October 4, 2026).** The test now campaigns exactly one chosen node instead of
  ticking every node's election timer at once, and asserts the property itself:
  every entry any node has committed is held by a majority, an isolated leader
  commits nothing, and a new leader's commit index moves only to an entry of
  its own term. A cut-off minority in the first case and the isolated leader
  in the second keep the check from being vacuous; with the leader's quorum
  rule weakened to one acknowledgement the suite fails.

  Checking the real property exposed a bug in the simulator transport itself:
  `simulator_network_client` sent every RPC from port 0 and took whatever
  message reached its node next as the reply, so with several RPCs in flight
  the reply from one follower could complete the call made to another. The
  leader then recorded a `match_index` for a follower holding nothing and
  committed on a majority that did not exist (seen 1 run in 25: a 5-node
  cluster committing an entry two nodes held). Each call now sends from a
  port of its own and the server replies to the request's source port. Every
  Raft test over the simulator was exposed to this. The history below is
  kept for the measurement lesson it records.

  Measured on an unmodified `main` binary under boost: **13/25 to 19/25 clean**
  depending only on machine load. Every observed failure is the same assertion,
  `BOOST_CHECK(leader->is_leader())` at
  `tests/raft_commit_implies_replication_property_test.cpp:265`, reached after
  ten heartbeat rounds and a 500ms sleep.

  The test asserts that the node elected leader is *still* leader after a window
  in which the logs show live `request_vote` / `request_pre_vote` retries — so a
  legitimate re-election during that window fails the check. The property being
  tested (committed entries are replicated to a majority) does not actually
  require the original leader to retain leadership; the assertion is a proxy
  that is stricter than the property.

  This matters beyond the test itself: **this suite's pass rate was used as the
  gate that rejected the simulator use-after-free fix above** for a session.
  Any future use of it as a regression signal needs the interleaved-arms
  protocol described there, or the assertion needs weakening to match the
  property first.


- **A PR that does not target `main` ran no CI at all, and reported itself
  green (found August 7, 2026 — FIXED August 8, 2026).** `ci.yml` now triggers
  on `pull_request: branches: ['**']`, so a stacked PR is covered like any
  other. The three options below were weighed and the first taken, because it is
  the only one that removes the trap rather than documenting around it — the
  other two leave a PR that is never retargeted, or whose author never reads the
  note, silently uncovered.
  - **The accepted cost**: a stacked PR now pays for the full matrix, ~55
    minutes of cold build per compat leg since the backend-matrix widening.
    Judged worth it against a failure mode whose whole danger is that it is
    invisible.
  - **Narrowed November 18, 2026.** On GitHub's 20-job account cap, the full
    matrix (~530 job-minutes, 31 runner slots) on every stacked push left 121
    runs queued for 4-5 hours, with 20 of 42 open PRs stacked. A stacked PR
    now runs every Build & Test leg, docs, and the cheap policy checks. Coverage,
    the future-backend suites, the build variants and clang-tidy are skipped
    until the PR targets `main`. Every stacked PR still shows a real build, so
    the original trap (no run at all) stays closed. **The part of the trap that
    comes back:** Coverage and the two Full suite checks are required, and a
    skipped required check counts as passing. A PR retargeted to `main`
    without a push would show those three green without having run them.
    Always push a retargeted PR, which the rebase-onto-main merge procedure
    already does.
  - The `gh pr checks <n>` habit below is still worth keeping, but it is now a
    backstop rather than the only defence.
  - Original entry follows, since the reasoning is what makes the fix legible.

  `ci.yml` used to trigger on
  `pull_request: branches: [main]`, so a **stacked PR** — one whose base is
  another feature branch — skips the entire workflow. PR #178 was opened that
  way and showed a single passing check (GitGuardian) with
  `mergeStateStatus=CLEAN`, because with no required checks present there is
  nothing to be missing. It looked greener than a PR that had actually built.
  - This is the house failure mode wearing a new hat: **machinery reporting
    success while doing nothing.** Worse than usual, because the signal is not
    merely absent — the absence renders as approval.
  - Retargeting the base to `main` afterwards does **not** start a run. The
    workflow's `pull_request` trigger uses the default activity types
    (`opened`, `synchronize`, `reopened`) and a base change is `edited`. A push
    is required.
  - The three options as they were written down, with the first now taken:
    widen to `pull_request: branches: ['**']` so stacked PRs are covered —
    honest, but every stacked PR then pays for the full matrix, which since the
    backend-matrix widening is ~55 minutes of cold build per compat leg; or add
    an `edited` type so at least a retarget re-runs; or simply do not stack PRs
    in this repo and say so somewhere a reader will find it. The first is the
    only one that removes the trap rather than documenting around it.
  - Still worth the habit, now as a backstop: **check `gh pr checks <n>`
    returns more than one row** before believing a PR is green. One row is not a
    pass, it is an absence.

- **Systematise "did the job actually do the work?" as CI jobs.** This repo's
  single most repeated failure is machinery that reports success while doing
  nothing — the count is past fifteen, and *every* instance so far was caught by
  a human reading a log on a hunch. That does not scale and it is not reliable:
  the ones nobody happened to look at are, by construction, still green. Turn
  the manual check into automated assertions that fail the build.
  - **Assert a test-count floor. DONE, August 7, 2026** —
    `scripts/check-test-run.sh --floor N`, wired into all four
    `check-test-run.sh` call sites in `ci.yml`.

    **The interesting part is why #172's version did not already cover this.**
    That script derives its expectation from `ctest -N` *with the same filter*,
    which is self-maintaining and catches a filter matching nothing or a target
    that failed to build. It cannot catch a **configure** regression, because
    `ctest -N` reads the same diminished registry the run did: the expectation
    shrinks in lockstep with the damage, every surviving test passes, and 100%
    of a smaller suite reports exactly like 100% of the whole one. The check
    built to prevent this repo's signature failure had that failure inside it.
  - The floor is the fixed point — a number in `ci.yml`, not read from the
    build, so a broken configure has to argue with a value it cannot influence.
    Floors are lower bounds, not equalities, so adding tests never conflicts;
    crossing one downward is meant to be a visible, justified edit like
    `coverage_floor.txt`. Set from PR #181's green run: **400** for
    `Build & Test` (actual 412) and the two compat legs (412 boost / 415
    stdexec), **395** for Coverage (actual 405), **7** for ThreadSanitizer
    (actual 7 — exact, because its `-R` is an explicit seven-name list).
  - **A stale claim removed with it:** the comment above the TSan check asserted
    that deriving from `ctest -N` made a dropped target "fail loudly". It did
    not, and that was the dangerous part — a protection documented but absent.
  - **Assert the skip list, do not just tolerate skips. Already covered** by
    #172's `--allow-skip`, and covered more strictly than this entry proposed:
    `ci.yml` passes *no* allowlist at all, so **any** skip fails. Every
    skip-capable test in this repo carries a label the job filters already
    exclude, so a skip appearing in these runs is a real regression rather than
    an expected one to be listed. Revisit only if a test legitimately needs to
    skip inside a filtered run.
  - **Surface first-attempt failures. PARTLY DONE, October 4, 2026.** Every
    `check-test-run.sh` call in `ci.yml` now reads
    `.github/ctest-retry-allowlist.txt` and splits retry-rescued tests into
    known flakes (each tied to a TODO entry) and new ones, in the log and the
    job summary. `--strict-retries` makes a new one fail the check step; CI
    passes it only when the repository variable `CTEST_STRICT_RETRIES` is
    `true`, which is not set yet. The reason is the data in the next entry:
    one in three test jobs had a retry-rescued test, and most of those tests
    appeared once in 54 jobs, so strict mode today would turn most runs red on
    flakes nobody has seen before. The two `ca_cluster_node_rpc_tls*` flakes
    this waited on are fixed (October 7 re-measurement below), and so is
    `beast_server_test`, the largest source after them; set the variable once
    a week of runs adds nothing new to the allowlist. The verdict is now read from the retry lines too
    (ctest prints those without the `N/M` prefix), so a test that failed every
    attempt is left to ctest's own failure and no longer also listed as a
    retry. Original entry:
    `ctest --repeat until-pass:3` hides
    flakes completely: the summary says passed and only the raw log shows the
    first attempt failed. **Two live examples found August 6, 2026 in PR #167's
    run** — `httplib_server_validation_test` failed 4 assertions on attempt 1
    and passed on attempt 2, and `grpc_transport_example_test` failed all three
    attempts on a hardcoded-port collision (`51702`, `Address already in use`;
    since fixed, the example now binds port 0 and reads `bound_port()`).
    Emit a "passed only on retry" report as a job summary, and fail (or open an
    issue) when it is non-empty. A flake nobody sees is a bug nobody fixes.
  - **Retry-rescued flakes on the allowlist (measured October 4, 2026).**
    54 test jobs across six green `ci.yml` PR runs on 2026-10-03 (Build &
    Test x5, Coverage, ThreadSanitizer, both full-suite backend legs). 20
    jobs had at least one test that failed its first attempt and passed on a
    retry, 25 such failures in all, and every run had at least three affected
    jobs. Coverage and ThreadSanitizer had none.
    - `ca_cluster_node_rpc_tls_test`: 10 of 54 jobs, 5 of 6 runs, every
      compiler, arch and backend. First attempts fail at either ~86-89 s or
      ~290-294 s, two fixed points that look like an internal deadline, not
      slowness. The biggest single source of retries.
    - `ca_cluster_node_rpc_tls_restart_test`: 4 of 54, always at 40.57-40.58 s,
      which again looks like a fixed timeout being hit.
    - `coap_dtls_connection_establishment_property_test`: 2 of 54, one of them
      a full 900 s ctest timeout, so each occurrence costs 15 minutes.
      **FIXED October 7, 2026**: a libcoap data race, not a timing flake
      (see the late-October-7 re-measurement below); off the allowlist.
    - Once each: `chaos_state_machine_safety_test`,
      `certificate_authority_property_test` (0.04 s),
      `simulator_property_test`, `raft_commit_implies_replication_property_test`
      (see its own entry), `multi_raft_scale_test`, `ca_test_fixture_unit_test`
      (0.19 s), `leader_transfer_test` (0.81 s), `integration_test`,
      `multi_raft_driver_agreement_test`. The sub-second ones fail fast, so
      they are logic races, not timeouts.
    All twelve are in `.github/ctest-retry-allowlist.txt`; delete a line when
    its flake is fixed.
    **Re-measured October 7, 2026** over 200 test jobs in 19 `ci.yml` runs
    (2026-10-06..07), all after the bootstrap-election fix
    (`set_campaign_requires_log_entries()`): the two `ca_cluster_node_rpc_tls*`
    tests failed **no** first attempt (they had been 14 of 54), so both are off
    the allowlist. Two new entries took their place:
    - `beast_server_test`: 27 of 200 jobs, failing in 0.1-0.6 s on every leg
      except ThreadSanitizer and Config Variants. Now the largest source of
      retries by far and the blocker for `CTEST_STRICT_RETRIES`. **Fixed
      the same day and off the allowlist:** every failure was the
      connection past the limit in the two connection-limit cases. Linux
      `connect()` fails with `ECONNRESET` when the server accepts and resets
      the refused connection before the connecting thread runs again. The
      tests assumed it always succeeds. `raw_connection::reached_server()`
      now accepts both outcomes (see the CHANGELOG).
    - `ca_cluster_node_test`: 5 of 200, three different ways. Two were test
      races, fixed the same day: the fixture's pre-picked ports could be taken
      before a node bound them (that node exited and the fixture waited out
      its 60 s; it now spots the exit and retries on fresh ports), and
      `property_17_issuance_survives_leader_failover` sent its revoke once,
      so a further leadership change between the two survivors turned it
      into a 503 (it now retries on the current leader; revocation is
      idempotent). The third, an uncaught SIGSEGV about 0.1 s in with no
      Boost output, is fixed (October 14): cpp-httplib's
      `getaddrinfo_with_timeout()` returned while glibc's resolver thread
      still owned its stack-local `gaicb`. See the CHANGELOG, October 14.
    **Re-measured late October 7, 2026** over 865 test jobs in 119 `ci.yml`
    runs (2026-10-06 00:00Z to 2026-10-07 22:20Z; the log tool returns the
    last 5000 lines, which still holds `check-test-run.sh`'s retry report):
    - `coap_dtls_connection_establishment_property_test` crashed its first
      attempt in 13 jobs: 11 memory access violations (fault address 0x30 or
      0x1cc) on a roughly 10 s grid, i.e. at a handshake attempt, and 2
      SIGABRTs. Cause: `establish_dtls_connection()` ran libcoap with no lock
      while `_io_thread` ran `coap_io_process()` on the same context
      (ThreadSanitizer: 27 races per run, including session refcounts and a
      free). Fixed by locking every libcoap call there and leaving I/O to
      `_io_thread`; TSan now reports 0. See CHANGELOG, October 7.
    - `proxygen_transport_test` passed every attempt in 672 jobs (0.91-3.92 s),
      so the `tls_request_vote_round_trip` ingress timeout is closed (entry
      below). Its ports overlapped `beast_server_test`'s and
      `beast_integration_test`'s, now fixed.
    - `performance_equivalence_property_test` failed once in about 641 jobs,
      and not on a timing threshold: a SegFault (`memory access violation at
      address: 0x6000000000`) at 0.63 s in a Coverage job (job 112724270778).
      Passing runs take 0.04-1.24 s, far inside every budget. The stdexec/
      boost timing sensitivity noted elsewhere in this file did not show up
      in CI. The SegFault was most likely Boost.Test's checkpoint string
      racing between worker threads that asserted concurrently; fixed
      October 16, 2026 (see CHANGELOG).
    - Rescued by retry and **not** allowlisted, by job count: `beast_server_test`
      70 (PR #516), `ca_cluster_node_test` 24 (20 are the clang++-18 SegFault
      ~0.1 s in), `redis_gateway_integration_test` 17 (always ~19 s),
      `connection_oriented_example_test` 10 (~0.28 s), `tcp_rpc_unit_test` 8
      (~4.9 s), `basic_connectionless_example_test` 7,
      `kythira_keep_alive_pointer_access_property_test` 7 (some SegFaults),
      `kythira_keep_alive_concept_compliance_property_test` 6,
      `network_node_send_non_delivery_property_test` 5,
      `tls_material_source_unit_test` 5, `coap_content_format_property_test`
      4 (~20.05 s), `http_transport_reload_property_test` 4, and about 30 more
      seen one to three times. Allowlisted and still frequent:
      `leader_transfer_test` 18, `simulator_property_test` 17,
      `integration_test` 15, `chaos_state_machine_safety_test` 13 (all 120 s
      timeouts on 10-06). Strict retries would be red on most runs today.
    **Re-measured October 15, 2026** over 214 test jobs in 18 `ci.yml` runs
    (2026-10-09..15): 64 retry rescues in 51 jobs. `beast_server_test` and
    `ca_cluster_node_test` last needed a retry before their fixes landed
    (October 13 and 14). The three most frequent rescues not on the
    allowlist were `coap_content_format_property_test` (6, plus 3 for its
    `_paced` twin), `basic_connectionless_example_test` (5) and
    `redis_gateway_integration_test` (4).
    - `coap_content_format_property_test`: **fixed October 15** (see the
      CHANGELOG). The libcoap client never enforced the per-RPC timeout it
      was given, and libcoap NACKs only the first queued request on each
      ICMP error, so the second and third sends to the test's closed port
      could wait out libcoap's retransmissions (over a minute) and fail the
      20 s wait.
    - `basic_connectionless_example_test` and
      `connection_oriented_example_test` (10 rescues on October 7): **fixed
      October 15.** Their scenarios assert that every send, connect, read
      and write succeeds, over simulator edges with 0.99 reliability, so
      each operation was a 1% drop. The old binaries failed 4 and 7 of 300
      local runs; with lossless edges, 0 of 300 each.
    - `redis_gateway_integration_test`: **fixed October 15**, and a real
      bug. `killing_a_shard_leader_gives_a_retry_error_then_recovers` got
      `$-1` for a key it had SET before the kill: in `leader` and
      `linearizable` read modes the gateway served GET from any node that
      called itself leader, and a just-elected one had not yet applied its
      predecessor's acknowledged writes. DEL and the immutable-value check
      read the same stale state. 2 of 52 local runs failed before, 0 of 32
      after.
    **Re-measured October 28, 2026** over 78 `ci.yml` runs (2026-10-24..28,
    read from the "Passed only on retry" annotations): 116 rescues not on
    the allowlist, in 39 tests, and 46 of the 78 runs had at least one, so
    strict retries would have failed 59% of runs (69 of 117 on October 23).
    - `multi_raft_node_s3_process_test`, 17 jobs, is **not a flake**. In 15
      of them `write_behind/acknowledged_writes_survive_a_leader_sigkill`
      failed with "1 of 2000 (or 1997) acknowledged keys are lost": with
      `--s3-write-behind 1`, killing the leader mid-load loses exactly one
      acknowledged write. The others were a SegFault in the test process
      during the load (line 605) and "host 2 never became ready". 102 local
      runs (the case alone, the whole binary, and the case under four CPU
      hogs; g++-13 Release against the stateful mock) never failed, so the
      failure now explains itself: it names each lost key, what reading it
      returned, which host acknowledged it, and every host's role changes,
      the killed process's included. Allowlisted only so strict mode can be
      judged on the rest; the next CI failure's message is the lead. **Open,
      and a durability bug until shown otherwise.** Two leads from the local
      runs: after the restart, leadership between the two survivors flips
      every 1-2 s with the term climbing each time (PreVote should stop
      that), and one in 22 whole-binary runs failed
      `group_commit_batches_and_the_baseline_does_not` on "leadership moved
      during the window", the same churn under 50 ms PUTs.
      **October 29, 2026: one real cause found and fixed, not yet proven
      to be this one.** Under write-behind a follower drops its lock while
      its AppendEntries barrier runs. A newer leader's AppendEntries could
      run in that window, step the node to the newer term and truncate the
      entries the first request carried; the first request then answered
      success in the old term, so the old leader counted entries this node
      no longer held toward a commit (and the stale barrier also raised
      `_durable_log_index` over the replacement entries). Both are fixed in
      `raft.hpp` and pinned by `raft_barrier_outlived_by_new_term_test`,
      which fails on the old code. It needs two leaders' AppendEntries to
      overlap at a third, live follower, so in this case only a leadership
      change before the kill, while all three hosts are up, can hit it;
      after the kill only two hosts are left.
      Keep the test allowlisted until a week of CI shows no lost key; if
      one appears, its message is the next lead.
      **November 5, 2026: there was no lost write.** The self-explaining
      message named the key every time: in all four hits after October 29
      (November 1-2) it was key 0, the first key `require_readable` reads,
      "read back as nothing (outcome 4)". Outcome 4 is `other`: no host
      answered. A leader that does not have a key answers `no_such_key`
      (outcome 3). Leadership flipped between the two survivors about once
      a second for ~20 s after the killed host restarted, the read gave up
      at its 20 s limit, and every key after it read back fine. The check
      now tells "lost" (a host answered with nothing or a wrong value) from
      "unanswered" (gives it 60 s more, then fails as such). From November 2
      17:00Z to November 5 (94 runs) the test was rescued 22 times, none a
      lost key: 19 `group_commit_batches_and_the_baseline_does_not`
      "leadership moved during the window" and 3 "host N never became
      ready", which was the restarted host failing to bind its old port.
      Fixed test-side: ports now come from below the ephemeral range (a
      bind(0) port can be handed to any outgoing connection, the survivors'
      reconnects to the dead host included, in the 30 s it is down), and
      the cluster runs the 1000-2000 ms election timeouts the binary warns
      below for S3 instead of 300-600 ms.
      **Still open, the cause of the churn:** the leader replicates on its
      tick thread, one follower after another, and the httplib client's
      `send_rpc` blocks for the whole round trip (it returns a ready
      future). A follower whose AppendEntries waits on a slow durable write
      (a 50 ms PUT, or a restarted follower catching up a long range)
      holds back the OTHER follower's heartbeat by that long, and past an
      election timeout that follower starts an election. Beast is
      asynchronous and does not do this. A fix is either an asynchronous
      httplib client or per-follower sends off the tick thread, with at
      most one outstanding per follower. Until then, S3 clusters on the
      httplib transport need election timeouts well above their followers'
      slowest AppendEntries. Re-survey the test about November 12; if
      clean, de-allowlist it.
      **Fixed November 10, 2026:** `cpp_httplib_client::send_rpc` now runs
      the blocking request on a worker of the target peer's send lane (up
      to `connection_pool_size` workers per peer, started on demand) and
      returns at once, so the leader's tick thread no longer waits out one
      follower before sending to the next. A lane holds at most four times
      the pool size waiting; past that a send fails at once, so a follower
      that is down does not collect a heartbeat per tick without bound.
      The CoAP, TCP and gRPC clients already completed their futures from
      their own threads. `http_client_send_lanes_test` pins it: on the old
      client a 1.5 s follower held a send to another follower 1.5 s.
      **Re-surveyed November 9** over the 99 `ci.yml` runs since that fix
      (#702): 4 rescues, against 22 in the 94 runs before it, and none a
      lost key, an unanswered read, an election in the window or a bind
      failure. Two were `leader_of` finding no leader right after an
      acknowledged warm-up write; the cases now wait up to 15 s for one.
      The other two were crashes, one each:
      - the test process itself took a SIGSEGV (address 0x6400000) in the
        SIGKILL case during the load (Full suite, stdexec, Nov 6). The
        October 24-28 survey saw the same once. The 16 writer threads share
        httplib clients' process and `host_process::_pid`, which the main
        thread writes in `stop()` unsynchronised; no core, so unproven.
      - a `multi_raft_node` host aborted with "terminate called without an
        active exception" right after start in the duplicate-host case
        (g++-13 arm64, Nov 6). **Explained and fixed November 9:** a data
        or control server that fails to start throws, and the exception
        unwound past the host's joinable driver `std::thread`, so the host
        aborted instead of printing the error. The driver is now joined on
        unwind. The likely failure underneath was a port collision the
        test itself caused: since #702 `free_port()` picked ports at
        random and could hand the same one out twice; it no longer does.
      Still allowlisted until the segfault is understood or a week passes
      without it. Next survey ~November 16.
      **Re-surveyed November 16** over the `ci.yml` runs since #730
      (2026-11-09..16, ~2,500 test jobs): 4 rescues.
      - Two were a host's control server failing to bind a port below the
        ephemeral range ("failed to bind 127.0.0.1:18908" and ":11540",
        both Full suite stdexec). Other tests in the same ctest run bind
        fixed ports in that range, and `free_port()` only checks a port
        is free at the moment it picks it. Since #730 the host now says so
        and exits rather than aborting. `start_all()` now gives all three
        hosts fresh ports and starts again (up to three times) when one
        exits on a bind failure.
      - One was the test process's own SIGSEGV again (address
        0x200000000, Nov 10, before the crash backtrace of 5da9983
        landed, so still no stack).
      - One was a `multi_raft_node` host SIGSEGV inside glibc
        `gai_suspend` (g++-13 arm64, Nov 14), on a leader whose AppendEntries
        to the SIGKILLed peer kept failing to connect. That is cpp-httplib's
        non-blocking getaddrinfo path (`getaddrinfo_with_timeout`, which our
        overlay patches for the early-return race, #547). **Root-caused
        November 17: two glibc defects (2.39, still in master).** The
        resolver worker stores a lookup's result before taking the request
        mutex, so a `gai_suspend()` that wakes in that window skips
        unlinking the waiter on its own stack, and the worker later writes
        through it. And `gai_cancel()` on a still-queued request never sets
        its status, so cpp-httplib's wait after a cancel never ends. Both
        are known upstream and unfixed since 2017: glibc BZ #20874 and the
        libc-alpha "gai_cancel()" thread, now BZ #35026; tested patches for
        both were attached to the bugs on November 21. A local
        16-thread stress of the pattern crashed or hung in 6 of 9 runs. The
        cpp-httplib overlay (port-version 2) now drops glibc's async API
        for its own fixed one (`async_resolver`: a pool of at most 64
        workers, heap-owned requests, a cancel that marks queued requests
        cancelled; numeric addresses inline). It is clean under ASan,
        UBSan and TSan stress, including timeout races and overload. Both
        glibc bugs reproduce on glibc master too; a glibc patch fixing
        both was tested locally, and the upstream report is pending. The test
        process uses the same httplib build, so its wild-address crashes may
        share this cause; the next survey (~November 23) will tell.
      **Re-surveyed November 24, 2026, and de-allowlisted.** Over the 251
      `ci.yml` runs from #835's merge (2026-11-19 01:19Z) to November 24
      (2,614 test jobs; the ~1,500 Build & Test and Full suite jobs run
      this test), it was never rescued by a retry and never failed: no
      segfault in the test process or a host, no bind failure, no lost or
      unanswered key. The host crash inside `gai_suspend` is gone with
      glibc's async resolver. The test process's own wild-address crash
      has not come back either, which fits it sharing that cause, but at
      2 in ~2,500 jobs before it was too rare for 1,500 clean jobs to
      prove it. It is off `.github/ctest-retry-allowlist.txt`; if it
      crashes again, a rescue now raises a warning (a failure in strict
      mode) and the crash backtrace of 5da9983 says where.
    - Fixed the same day, all test-side: `kythira_future_continuation_operations_property_test`
      (11: the clock started after Folly's `delayed()` timer had already
      begun, so a loaded runner read 0 ms), `behavioral_preservation_property_test`
      (5, Coverage only: a 10 ms wall-clock budget for a ready future),
      `missing_wrapper_functionality_unit_test` and
      `folly_concept_wrappers_integration_test` (3 and 2: one sample of a
      1-5 ms loop against another, under parallel ctest; now the best of
      seven interleaved trials), and the two `kythira_keep_alive_*` tests and
      `folly_concept_wrappers_interoperability_property_test` (7 together:
      fixed 10-100 ms sleeps before checking work on a thread pool, which also
      let a stack counter or flag die while tasks that captured it by
      reference were still queued, the SegFaults noted on October 7).
    - Allowlisted, two or more jobs each and not yet fixed:
      `raft_multi_node_property_test` 5 ("no leader" after a disruption
      round), `coap_cantcoap_integration_test` 4 (EDHOC re-bootstrap after a
      server restart gets a client error), `membership_change_joint_safety_test`
      4 (`truncated_configuration_entry_is_reverted`: the entry at the joint
      index reads term 2, below the new leader's 4, on both minority nodes),
      `coap_cantcoap_interop_test` 3, and at 2 each
      `raft_batched_durable_writes_test` (no leader within 4 s),
      `raft_multi_node_partition_test`, `raft_multi_node_fixture_test`,
      `coap_io_wait_mode_test`, `coap_libnyoci_interop_test`,
      `http_pre_vote_timeout_now_test` and `ca_cluster_node_rpc_tls_test`.
    - With those fixes and entries, 13 of the 78 runs (17%) would still have
      failed strict mode, every one on a test seen once. That is too many to
      set `CTEST_STRICT_RETRIES` yet; re-survey after a week on these fixes.
    - **Re-measured November 1, 2026** over the 8 `ci.yml` runs since #645
      (2026-10-29..31): 13 rescues in 11 tests. Every repeater, plus the
      allowlisted EDHOC ones, was traced to its first-attempt failure and
      fixed. Two were product bugs:
      - **Object-store engine, a hole at the start of the log.** The load
        path keeps the chain from the *lowest* log object. A concurrent
        append into an empty log could land a later segment before the
        first one, so a crash in between loaded `[3..4]` with nothing at
        1..2 (`object_store_batched_layout_unit_test`'s crash case, once).
        The first object of a run into an empty log now goes alone, before
        the rest; pinned by `batched_durable_writes_unit_test`'s
        `a_run_into_an_empty_log_sends_its_first_object_before_the_rest`,
        which fails on the old code.
      - **EDHOC, colliding OSCORE ids.** `run_edhoc_handshake` exports the
        one-byte Sender and Recipient IDs independently, so one handshake in
        256 derived equal ids and `oscore::security_context` refused them
        after a successful exchange. Every EDHOC flake read in the logs
        (`coap_cantcoap_integration_test` 4, `coap_cantcoap_interop_test` 4,
        `coap_libnyoci_interop_test` 2, `coap_libnyoci_oscore_test` 1) is
        this. The label-3 id is now flipped when it equals label 2's, on
        both ends; `coap_edhoc_oscore_bootstrap_test` runs 600 handshakes.
        Side finding, not changed: the libnyoci server's EDHOC and OSCORE
        refusals return `NYOCI_STATUS_UNAUTHORIZED`, which libnyoci maps to
        5.00, not the 4.01 its comments intend.
      - Test-side: `integration_test` (a 0.99-reliability edge under a case
        that asserts delivery), `simulator_property_test` (a +-50 % band
        that was 2.3 sigma; now 5 sigma over 1000 seeded sends),
        `network_simulator_connection_management_integration_test` (random
        ports could repeat within a case), `raft_multi_node_fixture_test`
        (a second election after `wait_for_leader()` returned left the check
        comparing against a stale leader id; 3 jobs, all the same line),
        `multi_raft_scale_test` (the hibernation loop stopped on its first
        condition with the second at exactly its bound, "100 >= 100"), and
        `raft_heartbeat_based_read_state_property_test` (node 2's no-op could
        commit before the case looked; node 3's replies are now delayed and
        an already-closed gap is accepted, never a stale read).
      All seven are off the allowlist.
    - **Second pass, November 1, 2026**, over the last 30 `ci.yml` runs
      (2026-10-28..11-01). Of the older allowlisted repeaters only
      `raft_multi_node_partition_test` (3) and
      `membership_change_joint_safety_test` (1) were rescued; the wider
      survey added `leader_transfer_test` (1, allowlisted) and two that
      were not allowlisted. One was a product bug:
      - **TLS material subscribers, unsubscribing mid-notification.**
        `basic_tls_material_source::publish` looped over the subscriber map
        while calling each callback, and the registry mutex is recursive,
        so a callback that dropped its own subscription erased the entry
        the loop stood on. `++it` then read a freed node:
        `tls_material_source_unit_test` died with a SIGSEGV at address 0
        once, and in practice the walk restarted, calling earlier
        subscribers twice. It now walks a snapshot of ids and calls a copy;
        `a_callback_dropping_its_own_subscription_spares_the_others` fails
        20/20 on the old code.
      - Test-side, all one Raft behaviour: a just-elected leader can still be
        deposed by a member whose timer fired before its first
        AppendEntries arrived, since a voter that has only granted a vote
        has not heard from a leader and so grants pre-votes.
        `raft_multi_node_partition_test` counted a term before the split as
        elected during it, and sent to a majority leader that churn then
        replaced; `membership_change_joint_safety_test` expected the entry
        overwriting the truncated configuration to carry the *latest*
        majority leader's term (3 < 6), not just a newer one than the
        joint entry; `leader_transfer_test` started a transfer from a leader
        about to be deposed and waited out its deadline. And
        `error_handler_exponential_backoff_unit_test`'s jitter check asked
        five ~26 ms-sigma samples to differ by more than 10 ms from the
        first (it now judges ten by their spread).
      Those three are off the allowlist. Still allowlisted and untouched:
      `multi_raft_node_s3_process_test` (item U), and, with no rescue in the
      30 runs, `raft_multi_node_property_test`,
      `raft_batched_durable_writes_test`, `coap_io_wait_mode_test`,
      `http_pre_vote_timeout_now_test` and `ca_cluster_node_rpc_tls_test`.
      `redis_gateway_disk_store_integration_test` (new on November 1) was
      rescued once and is left to the disk-backed cache work. **Fixed
      November 9, 2026**, with `cache_http_front_end_test` and
      `redis_gateway_integration_test` (rescued 15, 8 and 2 times in 52
      runs): see "Disk mode applies under the node mutex".
    - **`iam_node_test`, fixed November 10, 2026** (10 rescues in 52 runs
      to November 9; 3 were the redirect race #731 fixed). The rest stalled
      after a restart: the restarted node never applied the second account,
      or the member restarted with the wrong passphrase never saw the
      sealed secrets and so never exited. Every failure that dumped the
      Raft logs showed the same thing on one node: index 1 as an
      unparseable 42-byte line whose first 24 bytes were a TLS 1.3 record
      (`17 03 03 00 13` and 19 encrypted bytes, the size of a close_notify
      alert). `file_persistence` skips a line it cannot parse, so the node
      came back without index 1 and could apply nothing. The writer was
      `tls_tcp_rpc_client`: its `fd_guard` was declared after its
      `ssl_conn_guard`, so the socket was closed first and `SSL_shutdown()`
      then wrote close_notify to a closed fd number. In `iam_node` another
      thread had often just reused that number for the Raft log, opened
      `O_WRONLY` at offset 0 for its fsync. The socket is now closed after
      `SSL_shutdown()`; `tls_tcp_rpc_integration_test`'s
      `client_sends_close_notify_before_closing_its_socket` has a raw
      OpenSSL server check that close_notify arrives (it fails on the old
      order). Every user of the client was exposed (`iam_node`,
      `ca_cluster_node`), with whatever file or socket held the reused
      number as the target. Off the allowlist.
      **Once more, November 18, 2026:** 1 rescue in 433 jobs from
      November 17 to 18 (stdexec Full suite, before #820). Node 1 started
      an election against a healthy leader in term 2 (most likely the
      stale pre-vote round #820 stopped from campaigning), and from line
      125 on every
      request the test sent to the leader it had found earlier came back
      307 NotLeader. The case now re-resolves the leader (or a follower)
      on each attempt for every call it means for one, through
      `cluster::on_leader` and `cluster::on_follower`, as the first
      redirect check already did, so a legitimate election on a starved
      runner no longer fails it.
    - **`http_pre_vote_timeout_now_test`, fixed November 12, 2026** (6
      rescues in 54 runs to November 12, all in
      `transfer_and_scatter_move_leadership`, across all three HTTP
      transports). Every failure was the fresh-leader race above: the case
      sampled a leader, a pre-vote already in flight deposed it, and the
      transfer it had started never sent TimeoutNow and waited out its 20 s
      deadline. The case now starts from a settled leader. One failure
      showed a product gap too: the target then won the next election on
      its own timer, and the transfer still reported "deadline elapsed"
      while the target led. `drive_leader_transfer()` now settles the
      transfer as a success when this node has heard a valid AppendEntries
      from the target as leader of the current term, and that term is later
      than the one in which the transfer was requested (a new
      `_known_leader_term` tells a current leader from a stale
      `_known_leader`, which is never cleared). `leader_transfer_test`'s
      `a_target_that_wins_on_its_own_completes_the_transfer` blocks
      TimeoutNow and lets the target win by election; it fails on the old
      code. Off the allowlist.
    - **`raft_multi_node_property_test`, fixed November 13, 2026** (3
      rescues in 54 runs). Two causes, both test-side:
      - `raft_multi_node_fixture::submit()` picked its target with
        `get_leader()`, which also requires the leader's term to be the
        highest any running node holds. A minority cut off by `partition()`
        raises its term with every failed election, so once it passed the
        majority leader's term `submit()` saw no leader for the rest of the
        partition, although that leader was committing. One log showed node
        2 leading term 4 with nodes 1 and 4 while nodes 3 and 5 sat at term
        6, and the round failed "no leader". `submit()` now tries any node
        that believes it leads (`self_declared_leader()`); a stale one fails
        its bounded attempt and the loop moves on.
      - Two cases read `get_leader()` once right after a successful submit
        and required a value; a re-election in between failed them. They
        now wait for a leader.
      Off the allowlist.
    - **Re-surveyed November 18, 2026**, after the Tier 5 fixes (#820,
      #834, #841, #846-#850). The free plan's 20-job limit left most of the
      133 `ci.yml` runs created since #820 merged (08:06Z) queued or
      cancelled, so the sample is thin: 27 runs that finished test jobs,
      314 test jobs. **3 of the 27 runs would have failed strict mode**
      (11%), against 52 of 76 on November 16 and 34 of 70 in the runs from
      November 16 12:00Z up to #820 (926 test jobs). Every retry was in a
      different test, none allowlisted, and no allowlisted test needed one.
      - The repeaters of the window before #820 are gone, and every one of
        their rescues ran on a head without the fix:
        `leader_transfer_test` (16, without the stale pre-vote fix),
        `dynamodb_strong_cluster_test` (15, "terminate called after
        throwing std::system_error: Invalid argument", without the
        backend-before-host teardown order) and `hsm_object_import_test`
        (3, without #847). The one `dynamodb_strong_cluster_test` rescue
        after #820 was the same abort on a PR branch that had not been
        rebased onto it.
      - `dynamodb_raft_backend_test` (13 before, 1 after): a PutItem or
        DeleteItem answered InternalServerError when its leader was deposed
        after the proposal, which `raft_backend` returns by design and an
        SDK retries; the test's helper now retries the same way (#898).
        Four of the thirteen were instead
        `gsi_entries_reach_other_groups_through_a_leader_loss` missing its
        15 s wait for the index to follow the moves, unexplained; #898
        makes that check print what the index held.
      - `kythira_node_cluster_test` (1 after): a node ignored SIGTERM for
        30 s at teardown and left no trace, because the fixture removes the
        node directories. It now prints the node's log tail and thread
        stacks before the SIGKILL (#899).
      - `multi_raft_split_integration_test` (1 after, Full suite stdexec):
        `a_new_leader_holding_an_unapplied_split_never_loses_a_write`. The
        old leader stopped sending AppendEntries and heartbeats for 430 ms
        right after proposing the split, while still answering RPCs, so `b`
        timed out and won an election without the split. Not explained:
        `node` sends asynchronously and the test fabric fails a partitioned
        peer's RPC at once, so whatever held the host's tick is still to be
        found.
      - `multi_raft_driver_agreement_test`: no rescue in the 190 Build &
        Test, Full suite, No Folly, TSan, Coverage and Config Variants jobs
        whose head has the stale pre-vote fix, and none since #850, so its
        new shortfall breakdown has not fired. Its 11-17 rescue showed no
        leader churn, so that fix is not known to be the cause; it stays
        allowlisted until the breakdown names one or a week passes without
        a rescue.
      Strict mode stays off until a week of the fixed code is in; re-survey
      around November 25.
  - **Disk mode applies under the node mutex. DONE** (found November 9,
    2026; fixed November 13). `cache_kv_state_machine` fsynced a chunk,
    its pack record and the directory inside `apply()`, and
    `apply_committed_entries()` runs under the Raft node's `_mutex`, which
    `tick()` needs to send heartbeats. A slow fsync therefore silenced the
    whole node: under `ctest -j` beside the 1 GiB PUT, one apply stalled a
    leader for ~850 ms and its followers elected a new one. That was the retry
    rescue in the three Redis module tests above, which now keep their
    in-process chunk stores on tmpfs (`services/redis/tests/scratch_dir.hpp`)
    and use 500-1000 ms election timeouts. A production node runs
    150-300 ms by default, so a disk that stalls fsync for more than
    ~150 ms causes leader churn there too. The chunk bytes travel in the
    log (`put_chunk`), so apply is where they reach disk. Options: apply
    committed entries outside `_mutex` in core (the bigger change, and it
    helps every slow state machine), or have the cache machine hand chunk
    writes to a writer thread and acknowledge them before the next
    snapshot or commit point that needs them durable. **Fixed** the second
    way, inside `cache_chunk_store`, because lane 2's persistent-state-
    machine work (PR #735) is rewriting the same apply loop in core:
    every `chunk_refcounts` write (apply's `put_chunk` and `set`, the
    fetcher's stores, and the dead-record appends a delete makes) is now
    `chunk_durability::deferred`. It writes to the page cache and returns;
    the store's syncer thread fsyncs, and a large chunk stays at its
    temporary name, readable, until it has been fsynced and linked, so a
    crash still never leaves a final name with partial bytes. This is
    safe because the chunk bytes are also in the Raft log, which is
    durable before the entry commits; the state machine calls
    `wait_durable()` before every snapshot and split, after which the log
    may be compacted. An fsync failure is sticky and stops the next
    apply. `cache_fsync_stall_test` reproduces the stall: three hosts at
    150-300 ms election timeouts take six writes while every fsync takes
    800 ms. Before the fix the term went from 1 to 7 and five writes were
    refused; after it the writes take ~30 ms and no election starts.
    Left open: a snapshot or split that lands while an fsync is stalled
    still waits for it under the node mutex (once per 256 MiB of applied
    log by default), and `compact()` still copies and fsyncs a pack under
    the store mutex, which a deferred put then waits on. Neither has been
    seen to cost a leader; both would need the core change above.
    **Snapshot half fixed December 20, 2026**: it did cost a leader. On
    the shared bit63 CI runners an automatic snapshot waited ~2 s for the
    fsync in flight, the leader went that long without heartbeats, and the
    cache cluster test's 500 MB PUT was answered 503 (Redis Module main
    runs from December 19). The node now captures the state and a sync
    mark without waiting and saves the snapshot (and compacts) once the
    store has synced up to the mark (`deferred_snapshot_state_machine`);
    `cache_fsync_stall_test` has a case with snapshots every 512 KiB that
    lost the leader before. Splits and `compact()` still wait as above.
  - **Assert each job's configuration actually took effect. DONE** (October
    7, 2026). Every `ci.yml` leg that configures a build now runs
    `scripts/check-build-config.py` right after configure: `KYTHIRA_KCONFIG`
    names the leg's defconfig, every `CONFIG_` line in it resolved as written
    in `generated/autoconf.cmake`, `CMAKE_CXX_COMPILER` is the claimed
    compiler, and each leg-defining option (`CMAKE_BUILD_TYPE`,
    `KYTHIRA_SANITIZER`, `ENABLE_COVERAGE`, `KYTHIRA_DEFAULT_FUTURE_BACKEND`,
    the tidy shard, `KYTHIRA_GCP_REAL_TESTS`, ...) is declared by the project
    and set. A declared option matters: a `-D` the project no longer declares
    sits in the cache as `UNINITIALIZED` and configure still succeeds, which is
    how a renamed option looks; `KYTHIRA_GCP_REAL_TESTS` was read but never
    declared and is now an `option()`. The two hand-written greps (future
    backend, ThreadSanitizer) are folded into the script. One real gap found on
    the way: Kconfiglib loads a `CONFIG_X=y` whose `depends on` is unmet
    without any warning and resolves it to n, so strict mode never asks for
    X's package; `check_defconfigs.py` (the `kconfig-check` job) now fails on
    any assignment that resolves differently. No current defconfig trips it.
    **"All N cases entered" is DONE too, one level below ctest**: with
    `-DKYTHIRA_TEST_REPORT_DIR` (`cmake/TestReports.cmake`) every test writes a
    detailed Boost.Test report, and `check-test-run.sh --case-reports` fails on
    any case or suite reported "skipped" inside a passing binary — a false
    `precondition()` exits 0, so ctest says Passed (e.g. all five
    `coap_oscore_over_dtls_test` round trips would skip silently in a build
    that stopped linking OSCORE with DTLS). Wired into Build & Test, No Folly,
    Alternate CoAP Backends,
    Coverage, ThreadSanitizer and the future-backend legs; expected skips go in
    `--allow-case-skip`. Cases filtered out by `--run_test` or marked
    `disabled()` are decided in source and are not counted.
  - **Fail a "ran nothing" real-cloud run. DONE** (October 7, 2026):
    `scripts/run-real-cloud-suite.sh` runs ctest with `--no-tests=error`, and
    the AWS, Azure and GCP jobs fail with an `::error::` when enabled with
    every bundle disabled. `real-cloud-tests.yml` now also has an ungated
    `run-plan` job that writes which jobs will run to the run summary; a
    manual dispatch that selects nothing fails, and so does a run with the
    master switch on and every toggle off. A **scheduled** run with the master
    switch off only warns (`::warning::` plus "Nothing ran" in the summary),
    because that switch is a deliberate pause and a red run every Monday would
    bury real failures. Original entry: `real-cloud-tests.yml` treats
    `run_real_cloud_tests=true` as a master switch, and omitting it reports
    `skipped` — success with nothing run. A job that claims to have exercised
    real cloud resources and registered zero cases should be a failure, not a
    tick.
  - Related, and the reason this item sits third: the Beast × stdexec gap above
    is exactly this class of problem. The fix for that one gap is a wider
    matrix; the fix for the *class* is making "this job covered what it claims"
    a checked property rather than an assumption.

- **CoAP's 4.06 branch was unreachable, so an unsatisfiable `Accept` got a
  success carrying an undecodable body — FIXED August 8, 2026.** Found the same
  way as the entry below: by writing spec Task 16's CoAP case to Requirement 5.5
  and measuring, rather than to the code and asserting it back.
  - **Measured before the fix**, `tests/coap_negotiation_failure_test.cpp`: a
    raw libcoap peer declaring `Accept: application/cbor` against a JSON-only
    `coap_server` received `2.05 Content` with a 61-byte JSON body, and the
    handler *ran*. Requirement 5.5 specifies 4.06, with no payload, before the
    handler.
  - **Root cause, and why it was dead rather than merely rare.** The
    Accept-collection loop resolves each repeated `Accept` option through the
    registry and drops the ones it cannot resolve. An `Accept` naming only
    unsupported formats therefore collapsed to an *empty* vector — and empty
    correctly means "the peer stated no preference", which yields the default.
    The two situations are opposites and had become indistinguishable by the
    time the decision was made. Worse, every entry that *did* survive had been
    resolved through the registry, so it was a supported media type by
    construction and `select_output_media_type` could never reject it. The
    branch could not execute under any input.
  - **The failure mode was worse than a wrong status code.** A *success*
    carrying a body the peer had explicitly said it could not read makes the
    client report a deserialization failure, pointing the operator at the
    payload rather than at the negotiation that produced it.
  - **HTTP never had it, and the asymmetry is the lesson.**
    `parse_accept_header` keeps unsupported entries verbatim, so its list stays
    non-empty and the registry does the rejecting. CoAP has to map wire numbers
    to media types before it can decide, and **that mapping step silently
    doubled as a filter**. Any protocol that must translate before deciding has
    the same trap available to it.
  - Fix: record whether the peer sent any `Accept` option at all, and treat
    "sent one, none survived resolution" as the empty intersection it is. Blast
    radius was checked rather than assumed — `coap_client` emits `Accept` only
    for types from its own registry, so any node pair sharing a registry
    resolves every entry and is unaffected; only peers with disjoint format
    support change behaviour, from a silent wrong-format 2.05 to a clean 4.06.
    All 12 CoAP suites currently built pass against it.

- **A multi-serializer client could not talk to a single-serializer peer that
  does not speak its default — Requirement 7.3 violation, FIXED August 8,
  2026.** Found by writing spec Task 15's interop suite to the requirement and
  measuring what happened, rather than to the code and asserting it back.
  - **The defect, as measured** (`tests/multi_serializer_interop_test.cpp`): a
    `multi_serializer_registry<cbor, json>` client against a
    `single_serializer_registry<json>` server got
    `HTTP client error 415: Unsupported Content-Type: application/cbor` on every
    RPC, handler never entered — and *permanently*, since there was no retry and
    the capability cache is deliberately not written on failure.
  - **The cause is structural and remains so.** HTTP negotiates the *response*
    through `Accept`, read before answering; the request has no equivalent, so a
    client must commit to an encoding before hearing anything from the peer.
    What changed is what happens *after* the rejection.
  - **The fix is a blind retry**: on 415 (4.15 in CoAP) the client walks the rest
    of `preferred_media_types()` and caches whichever works, so a mismatched
    pairing costs one extra round trip on first contact and nothing thereafter.
    The shared policy is one function,
    `next_request_media_type_after_rejection` in `peer_capability_cache.hpp`;
    each transport owns its own loop because each has a different async shape.
  - **Why blind retry and not `Accept-Post`.** `Accept-Post` (W3C Linked Data
    Platform 1.0 §7.1) would let the rejecting server say what it *would* take,
    converging in one retry rather than up to N. It was rejected as the
    mechanism for two reasons. First, Requirement 7.3 promises interoperation
    "without requiring the single-serializer node to change" — an unmodified
    peer emits no such header, which is exactly the case the requirement is
    about. Second, it has no CoAP analogue, and the policy has to hold across
    all four transports. **Added August 9, 2026 as the optimisation layered on
    top** — use it when present, fall back to the blind walk when absent. See
    the entry below.
  - **Retrying is safe because 415/4.15 is answered before the handler runs.**
    That ordering was specified for side-effect reasons in Tasks 9/10/11 and is
    what makes a retry provably not double-apply. A fix predating it would have
    been far riskier.
  - **Single-serializer configurations pay nothing**: the one registered type is
    always the one just refused, so the helper returns `nullopt` on the first
    rejection and the original error surfaces unchanged. Pinned per transport,
    because that is the path that broke first — see below.
  - **The bug the fix nearly shipped with.** The first version *threw* out of
    the Future-returning `thenError` continuation on the exhausted path, which
    leaves the promise unfulfilled: callers saw "The associated promise has been
    destructed prior to the associated state becoming ready" instead of the 415.
    That path is every single-serializer deployment — i.e. everything shipping
    today — while the new multi-serializer path looked healthy. Caught by the
    Beast exhaustion case, then fixed in all three async transports by returning
    an exceptional future rather than throwing. **The lesson generalises: a
    Future-returning continuation must return, not throw.**
  - Covered per transport rather than once, because each implements its own
    loop: `multi_serializer_interop_test` (httplib),
    `beast_negotiation_retry_test`, `coap_negotiation_failure_test`,
    `proxygen_negotiation_integration_test`, plus the policy itself in
    `http_content_negotiation_unit_test`. Every one of them covers *both* the
    retry and the exhaustion path.
  - The deployment constraint this used to imply — a multi-serializer node's
    first declared serializer had to be one every peer could decode — no longer
    applies.

- **`Accept-Post` layered on top of the 415 retry — DONE August 9, 2026.** The
  blind walk above is still the mechanism, and has to be: an unmodified peer
  says nothing about itself, and that is the case Requirement 7.3 is about.
  `Accept-Post` (W3C LDP 1.0 §7.1) is the peer saying it anyway, so a client
  with N serializers converges on the second attempt instead of possibly the
  Nth.
  - **All three HTTP servers now emit it on 415**, naming every request media
    type they can decode, in preference order. 415 only — a 404 or a 400 says
    nothing about media types, and a client reading the header there would be
    acting on an answer to a different question.
  - **All three HTTP clients read it**, through one extra overload of
    `next_request_media_type_after_rejection` that takes the raw header value.
    Absent or empty is byte-for-byte the old behaviour, which is what keeps the
    common case free.
  - **A header naming nothing usable falls back to the blind walk rather than
    giving up.** A peer can list types we do not have, list types we already
    tried, send a wildcard, or simply be wrong about itself. In each case the
    walk is what would have run anyway, so trusting the header can cost a wasted
    round trip but can never turn an exchange the walk would have completed into
    a failure. That asymmetry is the whole justification for layering it on.
  - **CoAP is deliberately unchanged.** RFC 7252's option registry defines no
    "formats I would have accepted" response option, so a 4.15 carries nothing
    to read. Its retry call site now says so, rather than looking like an
    oversight.
  - **The header is parsed with `parse_accept_header`, not a second parser.**
    `Accept-Post` is a comma-separated media-type list with the same syntax, and
    two parsers for one grammar is how the copy that is subtly wrong stays
    hidden. Wildcards therefore arrive verbatim, fail `supports()`, and land on
    the fallback — which is right, since `*/*` narrows nothing.
  - **The real finding: both async transports were computing the informed
    choice and then throwing it away.** `boost_beast_client::send_rpc` and
    `proxygen_client::send_rpc` re-derived the request media type from
    `attempted` on every 415 re-entry, using the *two-argument* blind walk — so
    the `Accept-Post`-informed type the `thenError` had just chosen was
    discarded and the client walked its own list anyway. Both halves of the
    feature were present and correct and the feature did nothing. The only
    symptom was one extra round trip, which no existing assertion could see.
    Fixed by passing the chosen type down (`send_rpc`'s new
    `chosen_media_type`) instead of re-deriving it; that also removes a
    `.value()` on an `optional` whose non-emptiness was an unchecked precondition.
    `cpp_httplib_client` never had the bug — its retry is a loop in one function
    that assigns the choice directly.
    - **`coap_client::send_rpc` still re-derives**, and is still correct,
      because its retry is the blind walk and re-deriving reproduces the same
      answer. Left alone deliberately: the edit would be behaviour-neutral today
      and is not free of risk. Whoever adds a CoAP analogue for `Accept-Post`
      has to change that line first.
  - **Three serializers, not two, is what made any of this testable.** With two,
    the second is the only candidate left after the first rejection, so an
    informed jump and a blind walk pick the same type and every assertion passes
    with the feature deleted. The suites use `{cbor, alt-json, json}` against a
    JSON-only peer, where the walk *must* spend a round trip on `alt-json` and
    the jump *must not*. `alt-json` is a relabelled JSON serializer rather than a
    third real codec — the policy compares media-type strings and never encodes
    in it, and a real one would tie the suites to whichever optional serializer
    a build leg happened to install.
  - **The retry count is not visible from an RPC's return value** — both
    policies return the same response and invoke the handler the same number of
    times — so the suites read the `media_type_retry` metric instead. That moved
    `recording_metrics` out of `negotiation_test_harness.hpp` (which drags in an
    httplib client/server rig) and into `tests/recording_metrics.hpp`, so the
    Beast and Proxygen suites can observe the same thing without it.
  - Covered per transport, same as the retry itself: `accept_post_negotiation_test`
    (httplib, plus the server-side advertise checked on the wire with a raw
    `httplib::Client`), `beast_negotiation_retry_test`,
    `proxygen_negotiation_integration_test`, and nine policy cases in
    `http_content_negotiation_unit_test`. Each half was mutation tested
    separately — server stops advertising, client stops reading — and each
    failure was attributed to the half that caused it.
  - **Measured — August 12, 2026** (`examples/raft/accept_post_retry_benchmark.cpp`,
    registered as `accept_post_retry_benchmark_test`): four arms against one
    raw single-JSON peer that differs only in whether its 415 carries the
    header (raw `httplib::Server`, because the shipped servers always
    advertise — an absent header *is* the shipped client's blind-walk path,
    so both arms exercise production client code). Beast client, loopback,
    4-core dev host, 300 samples/arm, first-call arms on a fresh client per
    sample so the capability cache cannot erase the thing being measured:
    matched 240µs p50; **informed `Accept-Post` 537µs; blind walk 840µs** —
    the header saves almost exactly one ~300µs round trip out of the
    mismatch penalty; renegotiated steady state (same client, cache
    populated) **158µs p50**, cheaper than even the matched first call since
    it also reuses the connection — the "costs once per peer, not per call"
    amortisation claim measured rather than asserted. A second full run
    confirmed the ordering and the one-round-trip-per-step shape
    (393/872/1,458/204µs) while the absolutes moved ~1.5x with machine
    load — read the differences, not the floor, as the program's own
    banner says. Two raw-server
    defaults had to be overridden to make the numbers honest, both observed
    first: no TCP_NODELAY put a ~41ms Nagle/delayed-ACK signature on the
    steady-state arm (the same artifact
    `doc/http_transport_performance_comparison.md` documents for
    cpp-httplib), and the default keep-alive request cap closed the reused
    connection mid-arm (surfacing as a Beast end-of-stream crash at full
    sample counts that a 3-sample run never hit).
  - **A peer that 415s *intermittently* is now covered — August 10, 2026.**
    Every other suite drives a peer whose decodable set is fixed for the life
    of the test, because `cpp_httplib_server` derives what it decodes from its
    registry *type*. So the `peer_capability_cache` was written once and never
    contradicted anywhere in the tree, which left the claim that justifies it
    having no TTL and no invalidation path — a stale entry "costs at most one
    extra round" and "can never make a request fail", because the peer's entry
    "is corrected by its next successful response" — entirely unexercised.
    `accept_post_negotiation_test`'s fifth case stands a hand-rolled
    `httplib::Server` in front of a real client and flips what it accepts
    between RPCs: cbor refused → json cached → peer switches to cbor → the
    client re-negotiates and the correction sticks.
    - **The assertion is an attempt count, not a success.** A client that
      ignored the cache, one that corrected it, and one that never corrected it
      all complete all three RPCs. Five attempts means the flip was paid for
      once; six means it is paid again on every later call, forever.
    - **Mutation tested**: making `peer_capability_cache::record` refuse to
      overwrite an existing entry fails that case alone, at `6 != 5`, with the
      other four still green — so the case is attributable, and it is the only
      thing in the tree that can see the correction happen.
  - **The asymmetric peer was a real defect, and is FIXED — August 10, 2026.**
    This was carried here as "still not covered, and worth a look" on the
    strength of reading the code; measuring it confirmed it outright.
    `record()` stored the type the peer **answered** in while
    `select_request_media_type()` reused it as the type to **send** in, so the
    cache was only sound while those coincided — which they do for our own
    server and need not for a foreign one, since nothing in HTTP or CoAP
    obliges a peer to accept the media type it replies in.
    - **Measured before it was fixed.** `flipping_peer` gained an optional
      "answers in" type, and a sixth case stands up a peer accepting **cbor**
      and answering **json**, both types the client holds. Against the old
      code, three RPCs cost **five attempts** — send cbor, get json back, cache
      json, then 415-and-retry on every single later call. Not a slow
      convergence: no convergence, unbounded, and the RPCs all *succeed*, so
      only an attempt count can see it. After the fix, three attempts and zero
      retries.
    - **The fix is one line per transport**: record the *request*'s own
      `Content-Type`/`Content-Format` — the attempt the peer did not answer
      with 415/4.15 — rather than the response's. That is the direct evidence,
      and it is the only kind the cache is read for, since it steers the
      request leg alone. Six sites: cpp-httplib, Beast, Proxygen (both the
      generic-bridge and the folly fast path), libcoap, libnyoci and cantcoap.
    - **What it gives up, deliberately**: recording the response type let a
      pair drift onto the *peer's* preferred format for requests too. That was
      never a requirement, and it is worth nothing here — `default_media_type()`
      is `preferred_media_types()[0]`, so the drift could only ever move a
      request off our own top preference, and it is exactly the mechanism that
      produced the unbounded retry.
    - The claim in `peer_capability_cache.hpp` that justifies having no TTL —
      "costs at most one extra round" — was false for this shape of peer by an
      unbounded margin. It is now true, and the file says which fact it stores
      and why the other one looks identical. Requirement 6.4 said to store the
      response's type and has been corrected; 6.7 states the bound as a count.

- **CoAP's `Accept` option is not repeatable, and the client was sending several
  — FIXED August 8, 2026.** Found while adding the retry above, because that was
  the first time a *multi-serializer CoAP client* had ever run.
  - `coap_client` looped over `preferred_media_types()` adding one
    `COAP_OPTION_ACCEPT` per registered serializer, on the assumption that CoAP
    repeats options where HTTP comma-joins them. That is true of `Uri-Path` and
    **false of `Accept`**: RFC 7252 Table 4 marks option 17 without "R", so a
    request may name exactly one acceptable Content-Format.
  - **libcoap enforces it, and the failure was total.** A standalone probe
    against the linked libcoap shows the second `coap_add_option(...,
    COAP_OPTION_ACCEPT, ...)` returning 0 *regardless of the order of the
    values*, while two `Uri-Path` options both succeed. So every send from a
    multi-serializer CoAP client threw
    `coap_transport_error("Failed to add Accept option")` — multi-serializer
    CoAP did not work at all, rather than working suboptimally.
  - Latent because nothing in the tree had a multi-serializer CoAP client until
    Tasks 15/16's suites, and a single-serializer registry adds exactly one
    option and is fine. The same false premise is why the *server* walks a list
    of Accept options; that loop is harmless and is kept for tolerance, but its
    comment now says a conforming peer sends at most one.
  - The client now sends one `Accept`, naming the type it is encoding in. The
    cost is inherent to CoAP rather than to that choice: a CoAP client cannot
    express a ranked list, so it gets one guess at the response format where an
    HTTP client gets a preference order. The 4.15 retry moves it along with the
    request type, so a wrong guess still converges.

- **Proxygen content negotiation — answered and implemented (August 7, 2026 —
  resolved).** The open question was "is Proxygen a first-class transport?"
  **It is**, so it got Tasks 9/10's full treatment as spec Task 10a rather than
  the minimal "just fix the hardcoded label" alternative.
  - The defect was real and exactly as recorded: `application/json` hardcoded
    on the server response (`rpc_request_handler::onEOM`) and on both client
    request paths (`send_on_session`, `send_on_session_folly`), so a Proxygen
    node configured with `cbor_rpc_serializer` labelled every message JSON and
    lied on the wire. Requirement 9.4 names precisely this.
  - **The spec was amended before the code was written**, which is what the
    previous entry asked for. `requirements.md` and `design.md` had mentioned
    Proxygen zero times; both now enumerate it, the six acceptance criteria
    that name transports individually now name it, and `tasks.md` carries Task
    10a with a dated note saying the omission was an omission. Numbered `10a`
    rather than `17` because 11-16 are referenced by number from this file and
    from Task 10's own write-up.
  - **Two findings worth carrying forward, both specific to Proxygen:**
    - **Proxygen has *two* client send paths**, the generic bridge
      (Requirement 14) and the Folly fast path (Requirement 16), chosen by an
      `if constexpr` on the future backend, with separate function bodies and
      separate transaction bridges. Negotiating in one and not the other would
      have made a node's wire behaviour depend on which future backend it was
      compiled with — invisible under the default build, and surfacing only
      under the backend matrix the item above widens. Anything else that edits
      a Proxygen client path has the same trap.
    - **The response `Content-Type` had nowhere to live.** The shared
      `http_response` struct carried a status code and a body only, so neither
      bridge could see the header. It now carries the media type, filled by one
      `message_media_type()` helper that both bridges *and* the server's
      `RequestHandler` call — three hand-rolled copies of "strip the
      parameters, treat absent as empty" is the shape that ends up right in two
      places and subtly wrong in the third.
  - `tests/proxygen_negotiation_integration_test.cpp` pins the behaviour, and
    is **the first test anywhere that pairs one HTTP implementation's client
    with a different implementation's server** (raw `httplib::Client` against a
    live `proxygen_server`) — see the interop-grid item below, which this
    partially opens.

- **Test the client-implementation × server-implementation interop grid —
  COMPLETE August 9, 2026.** All nine cells are now covered: three on the
  diagonal by the equivalence suites, six off it by
  `tests/http_implementation_interop_test.cpp` (httplib ↔ Beast) and
  `tests/proxygen_implementation_interop_test.cpp` (the four involving
  Proxygen). The history below is kept because the *way* the item was
  repeatedly miscounted, and the mutation tests that made each batch of cells
  worth anything, are the reusable parts.
  Until August 7, 2026 there was **no test anywhere** that paired one HTTP
  implementation's client with a different implementation's server. The two
  tests whose names suggest otherwise do not:
  `beast_cross_transport_equivalence_test` runs httplib client → httplib server
  on port 18220 and Beast client → Beast server on 18221 and compares the
  *results*; `three_way_http_transport_equivalence_test` says so outright in its
  header — "against each transport's **own** client/server pair". Three
  implementations means nine cells; three were covered, all on the diagonal.
  - Equivalence is not interoperability. Each implementation's client is only
    ever exercised against a server that shares its assumptions, so two
    transports can pass every equivalence assertion and still fail to talk to
    each other. The same grid-with-only-a-diagonal shape as the backend matrix
    item above, on a different pair of axes.
  - **One off-diagonal cell now exists.**
    `tests/proxygen_negotiation_integration_test.cpp` (Task 10a) drives a live
    `proxygen_server` with a raw `httplib::Client`. It was written for the
    negotiation branches rather than for this item — a foreign client is the
    only way to send the headers that reach 415/406 — but it is the httplib →
    Proxygen cell, and it is the reason the response-label defect became
    testable at all.
  - **Count corrected August 8, 2026: five cells remained at that point, not
    the "seven" recorded here.** Nine cells, minus three on the diagonal, minus
    the httplib → Proxygen cell above, is five — the old figure did not follow
    from this entry's own sentences. Recounted by enumerating which client type
    each test file instantiates against which server type, not by arithmetic on
    the previous number.
  - **Two more cells landed August 8, 2026**, as
    `tests/http_implementation_interop_test.cpp`: `cpp_httplib_client` →
    `boost_beast_server` and `boost_beast_client` → `cpp_httplib_server`. Both
    **pass** — the two implementations do interoperate, which was not a
    foregone conclusion given the warning below. These are the two off-diagonal
    cells that build on every default CI leg.
  - **The new suite was mutation-tested against exactly the blind spot this
    item describes.** Making `boost_beast_server` reject any request whose
    `User-Agent` is not `raft-boost-beast/1.0` — a real difference, since the
    two clients genuinely send different agents — **fails the new interop suite
    and leaves `beast_cross_transport_equivalence_test` green**. That is the
    argument for this item, demonstrated rather than asserted: an
    implementation-specific assumption is invisible to a suite that only ever
    pairs a client with its own server.
  - **The last four cells landed August 9, 2026**, as
    `tests/proxygen_implementation_interop_test.cpp`: Beast → Proxygen,
    Proxygen → Beast, Proxygen → httplib, and — the "second look" the previous
    revision of this bullet asked for — `cpp_httplib_client` → Proxygen. That
    fourth one is **not** a duplicate of `proxygen_negotiation_integration_test`:
    that suite drives `proxygen_server` with a *raw* `httplib::Client`, which
    answers "would an arbitrary HTTP peer interoperate" and says nothing about
    `cpp_httplib_client`, which picks its own headers, body framing and error
    mapping. Four cells rather than three is why this item's count moved again;
    the number was right about what was *missing* and wrong about the raw-client
    cell already counting.
  - Separate file rather than three more cases in
    `http_implementation_interop_test.cpp`, because Proxygen is an optional
    vcpkg dependency: same `KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT AND
    KYTHIRA_BUILD_PROXYGEN_TRANSPORT` gate and the same three-transport link
    set as `three_way_http_transport_equivalence_test`. Everything except which
    client meets which server was factored into `tests/http_interop_rpc_rig.hpp`
    and is shared by both files — a cell's result only means something next to
    the other cells' results, so two rigs that drifted would turn "Beast →
    Proxygen passes and Proxygen → Beast fails" from a finding about the
    transports into a finding about the test files.
  - **All four passed on the first run**, which this item's own
    "expect red on day one" warning says to distrust, so each cell was mutation
    tested with a control, the same way the August 8 pair was:
    - `proxygen_server` made to reject `raft-boost-beast/1.0` and
      `raft-cpp-httplib/1.0` — the two cells with a foreign client into
      Proxygen fail (404), the two with `proxygen_client` still pass, and
      `three_way_http_transport_equivalence_test` stays **green**.
    - `boost_beast_server` and `cpp_httplib_server` made to reject
      `raft-proxygen/1.0` — the two `proxygen_client` cells fail (404 and 403),
      the other two still pass, and `http_implementation_interop_test` stays
      **green**.
    Four cells, four independent failures, each in the direction its own
    pairing predicts.
  - **A control that failed is worth more than the one that passed.** The first
    version of the Proxygen-server mutation rejected *every* agent but
    `raft-proxygen/1.0`, and `three_way_http_transport_equivalence_test` went
    red — not because equivalence tests can see interop failures, but because
    that suite's malformed-body/unknown-endpoint case drives all three servers
    with a raw `httplib::Client`. Narrowing the mutation to our own two clients
    restored it as a clean control. Anything treating that file as a pure
    diagonal control needs to know its second case is not one.
  - **The Proxygen blocker is gone.** This item used to depend on deciding
    whether Proxygen negotiates; it does, as of the entry above, so the
    Proxygen cells can now be written against specified behaviour rather than
    encoding today's accident as the expectation. Same caveat as the backend
    matrix — expect red on day one, so land fixes first or mark the new cells
    non-blocking with a dated note, never silently allowed-to-fail.
  - Note spec Task 15 already covers *serializer* interop (multi- ↔
    single-serializer, both directions, HTTP and CoAP). This item is the
    orthogonal axis — same serializer, different transport implementation — and
    the two should not be conflated when writing the tests.

- **Real-GCE suite: three silent no-ops found during the first live run
  (August 5, 2026) — all three fixed August 6, 2026.** All surfaced while
  verifying the zone-laddering escalation (PR #158) against real GCE, none
  affects that verification's result, and all are the same shape as the
  failures that run kept hitting — machinery that reports nothing and
  therefore reads as fine.
  - **`CostSummaryFixture` produced no output — fixed.** The
    `gcp_quorum_manager_real_gce_test` run that provisioned six VMs across
    three zones (`31055737271`) printed no cost summary at all — not a zero,
    nothing. Its early-out was `if (reps.empty()) return;`, which made "no
    reports registered" and "fixture never ran" indistinguishable. **It was
    the former**, settled by running a case against live GCE and watching the
    new warning print: no GCP case ever called `g_cost_accumulator.add()`
    (Azure's suite does so eleven times, AWS's three, GCP's zero), so the
    accumulator was always empty. Fixed by an RAII `case_cost_recorder` that
    files a report per case — RAII so a throwing case still reports, and so a
    newly added case cannot forget — wired into every provisioning case in
    both the Compute and MIG suites. The empty branch is now a loud WARNING
    rather than silence, in all three providers' fixtures. The summary
    renderer was extracted to a free `format_cost_summary()` so both of its
    branches are unit-testable offline; seven cases in
    `gcp_spot_escalation_test.cpp` cover it, needing no credentials.
  - **`BOOST_TEST_MESSAGE` output never appeared in real-cloud logs — fixed.**
    Boost's default log level (`error`) suppresses it, so every diagnostic
    written that way in the real-cloud suites was invisible — including
    `provision_escalates_past_zone_stockout`'s own record of which rung was
    refused and which one took over. Only the `std::cerr` `trace()` markers
    survived, which is the sole reason that case's behaviour could be
    confirmed at all. Fixed by exporting `BOOST_TEST_LOG_LEVEL=message` from
    `scripts/run-real-cloud-suite.sh` — an env var rather than a
    `--log_level` argument because ctest invokes each test through its
    registered command line, with no way to append one. Applies to the AWS
    and Azure real-cloud suites identically. The cost summary itself was
    additionally moved to `std::cerr`, so the spend record does not depend on
    a runner flag being set.
  - **Related, larger, and *not* test-only: `make_options()` set no retry,
    backoff or deadline policy on any client — fixed.** Every call in
    `gcp_compute_quorum_manager` inherited whatever google-cloud-cpp's
    default was, and `gcp_client_config::api_timeout` — documented as
    "maximum time allowed for a single GCP API call" — was consulted only by
    `gcp_operation_wait`, never by a client. The identical defect was present
    in all three copies of `make_options()` (`gcp_compute_detail`,
    `gcp_mig_detail`, `gcp_privateca_detail`), which were byte-identical; they
    are now one shared `include/raft/gcp_client_options.hpp`. Each client sets
    its service-specific `LimitedTimeRetryPolicy` (bounded by `api_timeout`)
    plus an exponential backoff and, for the LRO clients, a polling policy.
    Two transport bounds are set for the REST clients: `ServerTimeoutOption`
    and `rest_internal::TransferStallTimeoutOption` — the latter being the
    only one that aborts a stalled socket client-side, at the cost of
    depending on an internal-namespace option, which `__has_include` makes
    non-fatal to lose. PrivateCA is gRPC-backed and so gets the retry
    policies but not the REST bounds.

- **CoAP/Proxygen test-reliability sweep — four fixes, one item still open
  (August 4, 2026).** Full investigation record, with every
  before/after measurement, in
  [doc/coap-flake-investigation.md](coap-flake-investigation.md).
  - **`coap_thread_safety_property_test`'s "memory access violation at
    address: 0x1ac" — fixed** (`121f5ae`). Not a null dereference in the
    case Boost blames, which only calls `is_dtls_enabled()` (`return
    _config.enable_dtls;`) and cannot fault. A case that exceeds its
    `*boost::unit_test::timeout()` is unwound by Boost via `siglongjmp()`
    (`execution_monitor.ipp:873`), which **runs no destructors**: its worker
    threads are orphaned rather than joined, and go on reading a
    `coap_client` whose stack the *next* case has already reused. Fixed by
    heap-owning the transport and counters and capturing them by value as
    `shared_ptr`. Measured with the case forced to overrun: 11 crashes in 15
    runs before, 0 after, with SIGALRM firing in every run of both arms as
    the control.
  - **The same pattern in `coap_connection_reuse_property_test` and
    `coap_concurrent_processing_property_test` — fixed** (`1a52e1f`), 10
    crashes in 12 runs before, 0 after. These used a `[&]` catch-all
    capture, which is why an initial grep for `[&client` missed them.
  - **`coap_client::generate_message_token()` exceeded CoAP's 8-byte token
    cap — fixed** (`763f43b`). **A production bug, not a test issue.**
    Tokens were `"token_" + std::to_string(n)`, which reaches 9 bytes at
    n=100; `coap_add_token()` accepts an over-long token and `coap_send()`
    then drops the PDU, logging only a warning while `send_rpc()` returns a
    future that can never complete. A client silently stopped transmitting
    after its 100th request. Latent because nothing exercised the real
    libcoap path until `d54bc46` wired it into the non-stub build. Now a
    fixed-width 8-hex-digit encoding, with `send_rpc()` throwing on any
    over-long token so the failure can never be silent again, and
    `coap_max_token_length` `static_assert`ed against libcoap's own
    `COAP_TOKEN_DEFAULT_MAX`. Verified end-to-end: 101 dropped PDUs before,
    0 after, over the 200 requests `coap_thread_safety_property_test` issues.
  - **`proxygen_transport_test` TLS fixtures — CLOSED October 7, 2026**
    (`dd041bf`): 0 failed attempts in 672 CI jobs, 2026-10-06..07. RSA-2048 keygen via the `openssl` CLI cost 741-2966ms under
    load, against a 3000ms RPC deadline the test hardcodes in nine places;
    switched to P-256 (worst case 2321ms → 192ms under identical load; 3.09s
    → 0.72s in CI artifacts) and adopted `tests/test_timeout_scale.hpp`,
    which this suite uniquely lacked. **The failure was never reproduced
    locally** across 70 runs, so this reduces fragility rather than proving
    a root cause — tracked as still open in
    `.kiro/specs/proxygen-http-transport/tasks.md`.
  - **The unscaled-deadline sweep is done, and it is mostly a negative
    result.** `coap_negotiation_failure_test`'s `exchange_timeout` was found
    by accident — one bare `constexpr 5000ms` in a file where every case
    carries `scaled_timeout(30)`, so CI's `KYTHIRA_TEST_TIMEOUT_SCALE=4` gave
    the case 120s while the exchange inside it kept 5s. That raised the
    obvious question of how many others there were. Answer: of **17** bare
    duration constants across the 50 `tests/` files that do scale their case
    budgets, **two** could actually fail this way, and both are now
    `scaled_deadline`d — `coap_cbor_end_to_end_test` (the deadline is the
    RPC's *and* the budget of the `BOOST_REQUIRE(future.wait(...))` that
    follows) and `coap_content_format_property_test` (same, plus one case
    where it is purely the wait budget for the nack handler).
    - **The other fifteen were checked and deliberately left alone**, which is
      the part worth recording, because "same shape" was not enough — the
      discriminator is whether the deadline gates a *hard assertion*.
      `coap_connection_reuse` and `coap_confirmable_message` discard the
      futures they hand the deadline to and assert only that nothing crashes;
      `coap_future_resolution` counts a timeout error as a resolution, so
      expiry is a pass; `coap_multicast_delivery` waits only on already-failed
      futures from its error paths; `coap_config_test`'s four are config
      *validation* values, never deadlines. Five more —
      `coap_cipher_suite`, `coap_thread_safety`, `coap_post_method`,
      `coap_real_block_transfer`, `coap_dtls_handshake` — declared a
      `test_timeout` that nothing ever read; those are deleted, so the next
      sweep does not have to re-derive that they are inert.
    - **The sweep's population was files that call `scaled_timeout()`, and that
      is narrower than the problem.** `tests/CMakeLists.txt:4021` scales *every*
      CTest `TIMEOUT` property by the same factor, so a file with no Boost
      `timeout()` attribute at all still gets a 4x-wider outer budget in CI
      while any millisecond deadline inside it stays fixed — the identical
      mismatch, reached by a different route. `negotiation_test_harness.hpp` is
      a known instance: its RPC deadline and `request_timeout` are bare
      `3000`/`4000ms` under a CTest budget CI scales from 180s to 720s. Nothing
      has failed there yet, which is why this is recorded rather than changed;
      the point is that "the sweep is done" means one of the two populations.
      **Changed October 4, 2026:** the harness now passes all three through
      `scaled_deadline()`.
    - **`coap_concurrent_processing_property_test:57` is the one knowing
      exception.** It has the shape and it is left unscaled on purpose: the
      constant is handed to the `send_request_vote` whose synchronous portion
      the `[stall-probe]` is currently measuring, and changing that call's
      deadline mid-investigation changes the thing being measured. It is also
      inert today — the test discards that future, and the futures it later
      waits on are fresh `makeFuture()`s. Revisit once the stall entry below
      closes.
      **Revisited October 4, 2026:** the stall closed August 12, so the
      deadline is now `scaled_deadline(5000)` and the test's `[stall-probe]`
      lines and its `KYTHIRA_COAP_SEND_PROBE` switch are removed. The
      transport's own opt-in send-path probe stays; benchmarks still use it.
- **RESOLVED, and confirmed by re-running its own checks (September 12,
  2026).** This entry was still marked open a month after it stopped being
  true. Every one of the three facts below is now false, re-checked the same
  way they were originally established: `ci.yml` contains **22** occurrences
  of `KYTHIRA_KCONFIG`, **9** of `KYTHIRA_KCONFIG_STRICT` and **6** of
  `ci_full_defconfig` — the first legs configure at lines 295-296 with
  `-DKYTHIRA_KCONFIG=configs/ci_full_defconfig -DKYTHIRA_KCONFIG_STRICT=ON`.
  **Requirement 5.1 is in force**, `kythira_kconfig_require()` can fire, and
  the defconfig is named for a consumer that now uses it. The entry is kept
  because the diagnosis is worth reading and because *an entry that outlives
  its problem is itself the failure mode this section documents* — a status
  line nobody re-ran.

  **The original finding, August 10, 2026** — Kconfig strict mode is not
  exercised anywhere, and `ci_full_defconfig` is dead config, found while
  making strict mode runnable locally. Three facts, each checked rather than
  inferred:
  - **`ci.yml` contains zero occurrences of `KYTHIRA_KCONFIG` or
    `KYTHIRA_KCONFIG_STRICT`**, so every CI leg configures in *autodetect*
    mode, where `kythira_kconfig_gate()` opens unconditionally and
    `kythira_kconfig_require()` can never fire. `grep -rn ci_full_defconfig`
    across all `.yml`/`.sh` returns **nothing**: the file is named for a
    consumer that does not use it.
  - Its own header says it is "Intended for use with
    `-DKYTHIRA_KCONFIG_STRICT=ON` so CI fails fast if a dependency silently
    stops being installable in the CI image, per Requirement 5.1."
    **Requirement 5.1 is therefore not in force**, which is the actual finding
    — the fail-fast guarantee exists in CMake and is never invoked.
  - **The defconfig is also incomplete on its own terms.** Its header claims
    the only symbols differing from default are EDHOC, the two future backends
    and the two HTTP transports. Five bool symbols default `n` and are not
    listed: `COVERAGE` (deliberate and documented), plus `ION_SERIALIZER`,
    `PROTOBUF_SERIALIZER`, `COAP_TRANSPORT_LIBNYOCI` and
    `COAP_TRANSPORT_CANTCOAP`. So "every optional dependency selected (y)" is
    not what the file does.
  - **Do not simply set `CONFIG_ION_SERIALIZER=y` there to fix it.** CI's main
    legs install with `--x-feature=edhoc` only, so ion-c is absent from the CI
    image; turning it on would make a strict CI configure fail the moment
    strict mode was ever wired up. The same applies to `GCP_SDK`, which
    defaults `y` while `--x-feature=gcp` runs only in the dedicated GCP job.
    Whatever fixes this has to reconcile the defconfig with what each job
    actually installs, per job — it is not a one-line edit.
  - **Update August 11, 2026: the dead-config half is fixed.** Every
    CMake-configuring job in `ci.yml` (the four Build & Test legs, GCP SDK
    Build, Coverage, ThreadSanitizer, both Full-suite legs) now installs
    kconfiglib and passes `-DKYTHIRA_KCONFIG=configs/ci_full_defconfig`, so
    CI and a kconfiglib-equipped local machine resolve the same feature set
    from the same configure command. `cmake/Kconfig.cmake` now `FATAL_ERROR`s
    when an explicitly passed config file cannot be applied (kconfiglib
    missing), so a job that misses the pip install fails at configure instead
    of silently reverting to autodetect.
  - **Update August 12, 2026: strict mode is wired — Requirement 5.1 is in
    force.** The reconciliation the entry above called for: the four
    `default y` symbols whose dependencies the edhoc-feature image does not
    install (`GCP_SDK`, `GCP_PRIVATECA`, `DNS_DISCOVERY`, `POCO_DISCOVERY` —
    each read off green run 31569941823's "not found" configure lines, not
    inferred) are now explicitly off in `ci_full_defconfig`, and the GCP SDK
    Build job gets its own `configs/ci_gcp_defconfig` (GCP symbols on,
    **EDHOC off** — that job installs `--x-feature=gcp` only, so it never
    had lakers; under the old shared defconfig `CONFIG_EDHOC=y` was silently
    degrading there). All six configure sites in `ci.yml` now pass
    `-DKYTHIRA_KCONFIG_STRICT=ON`. Verified locally as a matched pair:
    strict + `ci_full_defconfig` configures clean, and strict +
    `ci_gcp_defconfig` against a tree without google-cloud-cpp fails with
    `CONFIG_GCP_SDK=y (strict mode) but google-cloud-cpp compute components
    not found` — the check fires on the condition it names. Note
    `DNS_DISCOVERY`/`POCO_DISCOVERY` were never built in CI (their deps are
    in no CI image); the defconfig now records that honestly, and a local
    build that wants them should configure without the CI defconfig (or with
    its own) rather than assume "full" includes them.
- **`CONFIG_PROTOBUF_SERIALIZER` did nothing — FIXED August 10, 2026.** The
  Kconfig gate is applied (`CMakeLists.txt:394`) but the *enabling* condition
  at `:512` is `if(Protobuf_FOUND)`, and `Protobuf_FOUND` is already set by the
  gRPC block's own `find_package(Protobuf CONFIG QUIET)` at `:301`. So the
  serializer is really controlled by `CONFIG_GRPC_TRANSPORT`, not by its own
  symbol. Demonstrated with a pair: with `CONFIG_PROTOBUF_SERIALIZER=n` and
  gRPC left at its default `y`, configure reports `protobuf_rpc_serializer
  enabled`; with `CONFIG_GRPC_TRANSPORT=n` as well, it reports `Protobuf not
  found. protobuf_rpc_serializer will not be available.` A user who turns the
  symbol off gets no warning and no effect. Contrast `ION_SERIALIZER`, which
  works precisely because `ionc` is probed *only* inside its own gate.
  - **The fix**: a `PROTOBUF_SERIALIZER_FOUND` variable computed *inside* the
    gate, used at the three consumer sites (`CMakeLists.txt:512`,
    `tests/CMakeLists.txt`'s two blocks). `Protobuf_FOUND` was never this
    feature's to read. Verified as a three-way matrix rather than one run,
    because the risk was regressing the default: **autodetect** (no Kconfig —
    what every CI leg actually does) still reports the serializer enabled,
    unchanged; **`CONFIG_PROTOBUF_SERIALIZER=n` with gRPC left on** now
    disables the serializer and its five tests while `raft_grpc_transport`
    stays enabled, which is the behaviour the symbol always claimed; and
    `ci_full_defconfig` keeps it enabled. All five `protobuf_*` binaries build
    and pass.
  - **`ci_full_defconfig` gained `CONFIG_PROTOBUF_SERIALIZER=y` in the same
    change, and had to.** Honouring the gate made the symbol load-bearing, so
    leaving it off that list would have silently dropped protobuf from the one
    configuration named "full". Safe to select, unlike ion: `grpc` is an
    unconditional `vcpkg.json` dependency and pulls protobuf in everywhere.
  - **The messages now distinguish the two reasons.** "Protobuf not found" was
    emitted for a deliberate `=n` as well as a genuine absence — and before the
    fix, `=n` produced the *enabled* message, so the log actively misreported
    the configuration.
- **`CONFIG_COAP_TRANSPORT=n` was inert — FIXED August 10, 2026**, by splitting
  the feature from its backend. The last finding from the gate audit, and the
  only one that needed a decision rather than an edit.
  - **The decision**: `n` means *build nothing* — no CoAP target anywhere. `y`
    with every backend off means *build the transport without a backend*, i.e.
    the backend-free surface, which is a supported configuration rather than an
    accident of a host missing a library.
  - **That required a new symbol.** `COAP_TRANSPORT` was both the feature and
    the libcoap backend (its help text read "find_package(libcoap …). Backs
    LIBCOAP_AVAILABLE"), so "enabled with no backend" was not expressible as a
    *configuration* — only as a property of the machine. `COAP_BACKEND_LIBCOAP`
    (default `y`, so existing builds are unchanged) now sits alongside
    `COAP_TRANSPORT_LIBNYOCI` and `COAP_TRANSPORT_CANTCOAP`, making all three
    backends symmetrical.
  - **The strict-mode requirement moved with it**, from the feature symbol to
    the backend symbol. Left on the feature it would have contradicted the new
    semantics by rejecting a legal backend-free build; on the backend symbol it
    still fails fast when libcoap stops being installable in an image that
    asked for it.
  - **Verified as a three-way matrix**, and the counts are the evidence rather
    than the messages: `y` + libcoap → 523 targets / 56 CoAP (identical to
    before the change); `n` → **467 / 0**, and 523−467 = 56 exactly; `y` +
    `COAP_BACKEND_LIBCOAP=n` → 523 / 56 with `LIBCOAP_AVAILABLE` absent, and
    `coap_content_negotiation_unit_test` builds and passes there, so the
    backend-free surface genuinely compiles rather than merely configuring.
  - The single old warning (`libcoap not found. CoAP transport will not be
    available.`) is now three messages, because it was wrong in both new
    directions — it fired for a deliberate backend-free build, and it claimed
    unavailability in configurations that built all 56 targets.
  - **The gating is where the work was.** The CoAP targets were spread over
    four depth-0 clusters in `tests/CMakeLists.txt` plus five scattered
    `add_network_test()` one-liners and six `examples/raft` entries. Two of the
    four clusters could not be wrapped at their obvious boundaries — the
    regions spanned an `if(TARGET Folly::folly)` block, so an `if()`/`endif()`
    pair there would have been unbalanced. Boundaries were computed by nesting
    depth and checked for homogeneity (no non-CoAP target inside) before
    editing.
  - **Measured with the other symbols held constant** — `ci_full_defconfig`
    against the same file plus `CONFIG_COAP_TRANSPORT=n`, so only that symbol
    moves: **523 targets both ways, 54 `coap_*` targets both ways, and the two
    target lists are identical.** The symbol changes nothing it claims to. The
    root does print `libcoap not found. CoAP transport will not be available.`,
    so the log says the feature is off while the build is byte-identical.
    - A first attempt at this measurement compared against a defconfig
      containing *only* the CoAP line, which silently also turned off Beast,
      Proxygen, protobuf and the alternate backends and produced a 26-target
      difference that had nothing to do with CoAP. Hold the other symbols
      constant or the number is meaningless.
  - **The mechanism is not the one first suspected.** `LIBCOAP_FOUND` is indeed
    re-probed outside the gate, but at exactly one site
    (`tests/CMakeLists.txt:2178`, for `coap_integration_test`'s link line). The
    reason all 54 survive is simpler and larger: **the CoAP test targets are
    gated on `if(TARGET Folly::folly)`, never on CoAP.** They were never
    connected to the feature symbol at all.
  - **What is genuinely undecided, and why this is not just "add the gate".**
    Those targets currently build against the compiled-out path when libcoap is
    absent, and that path has value — enabling `LIBCOAP_AVAILABLE` for the
    first time is what surfaced a batch of latent bugs, so the backend-free
    surface is worth compiling. The question is whether `CONFIG_COAP_TRANSPORT`
    should mean "do not build the CoAP transport at all" or "build it without a
    backend". Pick one and make the symbol mean it; today it means neither.
    `feat/coap-transport-libnyoci`'s own "cover the backend-free surface in
    every build" commit suggests the second reading was intended, in which case
    the fix is mostly to stop the root printing "will not be available" for a
    build that still contains the whole suite.
  - **DONE**, re-checked October 4, 2026: `pkg_check_modules(LIBCOAP ...)`
    now sits inside `if(KYTHIRA_BUILD_COAP_TRANSPORT)` in
    `tests/CMakeLists.txt`, with `coap_integration_test` itself.
    Related and smaller: whichever reading wins, the one ungated
    `pkg_check_modules(LIBCOAP ...)` at `tests/CMakeLists.txt:2178` should move
    inside the decision, so `coap_integration_test` stops linking libcoap in a
    configuration that says CoAP is off.
  - **The gRPC half is DONE**, re-checked October 4, 2026: the
    `if(gRPC_FOUND AND Protobuf_FOUND)` test is inside
    `kythira_kconfig_gate(GRPC_TRANSPORT)` in the root `CMakeLists.txt`.
    **The latent-duplicate audit is DONE**, October 7, 2026. Every
    `find_package`/`pkg_check_modules` in the tree was checked against every
    `if()` that reads its result outside the gate that runs it. Three real
    leaks, all fixed:
    - **pkg-config results outlived their gate.** `pkg_check_modules()` keeps
      `<PREFIX>_FOUND` in the CMake cache, so in a tree configured once with
      a feature on, setting its symbol to n (menuconfig, or another
      `-DKYTHIRA_KCONFIG=`) skipped the probe and left the feature compiled
      in. Measured: `CONFIG_DNS_DISCOVERY=n` in such a tree kept
      `KYTHIRA_HAS_LDNS` and libldns on 306 targets; a fresh tree had none.
      Same for `LIBCOAP`, `LIBNYOCI`, `LIBSSH2` and `FIU`.
      `kythira_forget_pkg_found()` (`cmake/Kconfig.cmake`) now clears each one
      before its gate, and `scripts/verify-kconfig-reconfigure.sh` (run by
      the Config Variants job) checks that a reconfigured tree matches a fresh
      one.
    - **`tests/` and `examples/raft/` re-ran `pkg_check_modules(LIBCOAP)`**
      whenever the transport was on, linking libcoap into builds with
      `CONFIG_COAP_BACKEND_LIBCOAP=n` and refilling the cache entry the root
      had cleared. Both are gone; libcoap comes through `network_simulator`.
    - **The ACM PCA probe overwrote `AWSSDK_FOUND`/`AWSSDK_LINK_LIBRARIES`**,
      which `tests/`, `cmd/multi_raft_node` and `cmd/raft_object_backup` read
      as the core SDK's. `aws_s3_client_unit_test` links that list alone and
      still got s3 only because AWSSDKConfig.cmake also leaks its service list
      between calls. The root now saves and restores both around the probe,
      and the acm-pca use sites read `_KYTHIRA_AWS_ACM_PCA_FOUND`.
    Checked and safe by construction: the gRPC and protobuf blocks (both test
    `Protobuf_FOUND` inside their own gates), every `kythira_find_optional`
    result (a normal variable, never set when its gate is off), and the
    `TARGET google-cloud-cpp::*`, `libcoap::coap-3`, `lakers::lakers`,
    `ionc`, `proxygen::proxygen` and `Azure::*` tests (no other package
    creates those targets). One remaining, unfixed: `TARGET OpenSSL::SSL`
    (56 sites) is what most consumers test, and a TLS-enabled cpp-httplib
    config package imports OpenSSL itself, so `CONFIG_OPENSSL=n` would likely
    not remove OpenSSL from those targets (inferred, not measured). No
    defconfig or CI job turns OpenSSL off; `minimal_defconfig` keeps it on
    because `certificate_authority` needs it regardless.
  - **A correction worth keeping.** Three places in the tree recorded that an
    overrunning case aborts via `~std::thread()`'s `std::terminate()` on a
    still-joinable thread. That is true of a normal exception unwind and
    false of the signal path that actually occurs, and it drove four previous
    "fixes" (`92d824b`, `bc39d04`, `9727d38`, `5a9c5ff`) that shrank
    workloads or raised timeouts — each lowering the odds of the crash
    without removing it. It also nearly produced a fifth: restoring an RAII
    thread-joiner, which would have been inert for exactly that reason.
    Reading Boost's own source rather than the comments in the tree is what
    broke the cycle.

- **`coap_concurrent_processing_property_test` stalls at its 720s budget —
  ROOT-CAUSED AND FIXED, August 12, 2026: client-wide `_mutex` starvation
  by the io-pump thread's 20ms-blocking `coap_io_process()` (see "The fix
  this points at — MADE and measured" below for the fix and the 20/20-green
  after-measure). The entry's investigation history is kept in full — three
  instruments in a row disproved the prose they were built to confirm, and
  that chain is the durable knowledge here. (The *runner*-starvation
  reading below was DISPROVEN August 9; the lock-starvation finding that
  replaced it is what held.)**
  The crash pattern in this test was fixed in `1a52e1f` (see the sweep above);
  this is a *different* failure in the same test, and it has recurred:

  | PR | head | result |
  |---|---|---|
  | [#187](https://github.com/bit63-org/kythira/pull/187) | `736f7f5` | SIGALRM at 720s, re-run green |
  | [#190](https://github.com/bit63-org/kythira/pull/190) | `ab6f7e8` | SIGALRM at 720s, 3/3 retries, re-run green |
  | [#199](https://github.com/bit63-org/kythira/pull/199) | `bea9a88` | SIGALRM at 720s, **3/3 retries all failed**, `[stall-probe]` present |

  Every time the PR was innocent — #187 touched only `ci.yml`, #190's head had
  already passed the same job one run earlier, and #199 adds test files that
  this binary does not link. 720s is the case's `timeout(180)` times
  `KYTHIRA_TEST_TIMEOUT_SCALE=4`, so the budget is exhausted rather than a lock
  being held forever.

  **August 9, 2026: the probe fired, and it answers the question the entry was
  written to ask.** Run
  [31342882519](https://github.com/bit63-org/kythira/actions/runs/31342882519),
  job `Build & Test (clang++-18, x64)`, three attempts under
  `--repeat until-pass:3`, ~40 `[stall-probe]` lines. Two readings, both
  unambiguous:

  - **`gap_ms=0` on every single iteration of all three attempts.** The process
    is being scheduled. Whatever this is, it is not the runner declining to run
    it *between* iterations, which is what the reconstruction below claimed.
  - **`loadavg` is 0.00–0.22 throughout**, on a 4-core runner. The machine is
    idle. That removes contention as the explanation rather than leaving it as
    a hypothesis, and it is the reason this reading is a finding and not a
    swapped guess.

  All the time is in `prev_body_ms`, and it is enormous and wildly variable —
  60ms, 2 330ms, 46 660ms, 102 006ms, 194 037ms, **286 874ms** — inside a body
  that on this same test takes 21–141ms locally.

  ```
  [stall-probe] iter i=7  gap_ms=0 prev_body_ms=1568   elapsed_ms=74495  loadavg=[0.18 0.62 1.90 ...]
  [stall-probe] iter i=8  gap_ms=0 prev_body_ms=102006 elapsed_ms=176501 loadavg=[0.03 0.44 1.70 ...]
  [stall-probe] iter i=13 gap_ms=0 prev_body_ms=194037 elapsed_ms=699701 loadavg=[0.00 0.07 0.95 ...]
  ```

  **What that leaves.** The body is four steps: `acquire_concurrent_slot()`, a
  5ms sleep, `send_request_vote()` — whose future is deliberately *not* waited
  on — and `release_concurrent_slot()`. One of those is taking minutes on an
  idle machine. `send_request_vote` is the only one that touches a socket, so it
  is the obvious suspect, but the probe as it stood could not say so and neither
  can this entry. **The instrumentation is therefore split one level finer**: a
  `[stall-probe] body i=N acquire_ms=… send_ms=… release_ms=…` line per
  iteration, emitted inside the body rather than carried to the next line, since
  the iteration that stalls is exactly the one a deferred line would never print.
  The three sum to the next line's `prev_body_ms`, which is the cross-check that
  they bracket the right calls.

  **This is the third instrument in a row whose first reading contradicted the
  prose it was built to confirm**, and the reason to keep writing them: the
  "between iterations" reading was reconstructed by hand from timestamps in
  #190's log, and it was wrong.

  **What #190's log was read as saying — kept because the reading is what the
  probe disproved, not because it is true.** Every request appeared to be sent
  *and* processed within the same millisecond, with the stalls entirely
  *between* iterations and nothing logged at all:

  ```
  04:02:40.901  ... token=00000008 processed
  04:03:57.567  ... token=00000009        <- 77s later
  04:05:22.884  ... token=0000000a        <- 85s later
  04:09:02.230  ... token=0000000b        <- 220s later
  ```

  The argument ran: a held lock or a lost future would strand a request
  *mid-flight*, with a token outstanding and no completion logged; this is the
  opposite shape, every unit of work completing instantly with the process not
  scheduled in between, which points at runner starvation rather than at this
  test's own concurrency. **The probe measured both intervals directly and
  found `gap_ms=0` everywhere on an idle machine, so that inference does not
  hold.** The most likely reconciliation is that these log lines came from the
  transport's own threads and were never a faithful record of where the
  *test's* iteration boundaries fell — which is precisely why the intervals had
  to be measured in the test rather than reconstructed from a log.

  The companion argument — that 400+ other tests in the same job did not stall,
  so this is the test *exposed* by starvation rather than the one causing it —
  now cuts the other way. Nothing was starving it, and it stalled anyway.

  **Not reproducible locally.** Runs in 1-2s under both g++-13 and clang++-18,
  including under 3x CPU oversubscription. Against ~48s for the same test on a
  GitHub runner — a 25-50x gap that is itself worth explaining, and which means
  local runs cannot currently falsify anything here.

  Next steps, cheapest first:
  - ~~Log wall-clock deltas per iteration in the test itself~~ and
    ~~sample load on the runner~~ — **both done**, in
    `test_concurrent_request_processing_property`. Every iteration emits one
    `[stall-probe]` line carrying `gap_ms`, `prev_body_ms`, `elapsed_ms` and
    `/proc/loadavg`, plus an `entry` line with `hw_concurrency` and an `exit`
    line with the total. Three things about it are load-bearing, and each
    was a way of getting it wrong that had to be checked rather than assumed:
    - **Written to `std::cout`, not `BOOST_TEST_MESSAGE`.** Boost's default
      log level discards messages: this case's existing
      `BOOST_TEST_MESSAGE("Peak concurrent requests: ...")` appears **zero**
      times in green run 31317748177's job log. `ctest --output-on-failure`
      dumps a failing test's stdout, which is how #190's token lines reached
      the artifact, so stdout is the only channel known to survive.
    - **Emitted and flushed per iteration, never summarised at the end.** The
      failure is a SIGALRM at the case's own timeout, which unwinds by
      `siglongjmp()` and never reaches the end of the case — an end-of-case
      summary would be empty in exactly the run that needs it.
    - **Both `gap_ms` and `prev_body_ms`, not one of them.** The entry above
      reads the #190 log as stalling *between* iterations, so `gap_ms` alone
      looked sufficient. It is not: locally `gap_ms` is **0 on every
      iteration** while `prev_body_ms` ranges 21–141ms, i.e. all the time is
      *inside* the body. An instrument reporting only the gap would have read
      0 forever and looked like a clean run — and on CI it read 0 too, which is
      what disproved the starvation hypothesis rather than confirming it.
  - ~~Attribute the stall to the gap or the body~~ — **done, it is the body**,
    on an idle runner. See the August 9 reading above.
  - **Split `prev_body_ms` into its three calls** — done in the same commit as
    this entry: `acquire_ms`, `send_ms`, `release_ms` per iteration. Run before
    shipping, per this file's own rule about instruments that read 0 forever,
    and it reads: **`acquire_ms=0` and `release_ms=0` on every iteration, with
    `send_ms` carrying 101–463ms** — i.e. locally the entire body is
    `send_request_vote`, and the two slot calls are free. So the instrument
    discriminates, and it already names the step locally.
  - **`send_request_vote` is therefore the suspect, and the odd part is that it
    should not block at all here.** The test does not wait on the future it
    returns — it discards it and pushes a ready one instead — so every
    millisecond in `send_ms` is synchronous work happening before the future is
    handed back. 101–463ms of that locally is already more than a non-blocking
    send should cost; the CI occurrence would make it 100–290 *seconds*. Confirm
    against a CI reading before acting: the next stall says whether `send_ms`
    carries the minutes there too, and if it does, the question becomes what
    inside `send_request_vote` is synchronous.
  - **The local/CI gap is still unexplained**, and matters less now than it did:
    the whole 3-case binary takes 37.60s on CI (green run 31317748177) against
    ~0.7s for case 1 locally. A local green run still falsifies nothing, but the
    CI reading no longer depends on reproducing it.
  - **The scheduling fix is off the table** unless something new revives it.
    Isolating this test from `ctest -j`, or sizing its budget against
    contention, would have been the response to starvation; the runner was idle,
    so neither addresses what was measured.
  - Do **not** simply raise the timeout. That is the fifth iteration of the
    cycle documented in the sweep above, and it has never removed a failure.

  **August 11 (run 31457419633, g++-13 x64): the CI reading arrived, and it
  is the body's send.** 30 samples across three attempts: `acquire_ms=0
  release_ms=0 gap_ms=0` in **all** samples, 1-minute loadavg 0.00–0.08
  throughout, and `send_ms` min=40 / median=19,881 / **max=372,109**. Lock
  contention on the slot, scheduler starvation and CPU load are all ruled
  out; the entire stall is inside a single `send_request_vote` call on an
  idle machine. (The interleaved "resource exhaustion" warnings counting
  0,1,2,…,11 with connection count are the test exercising the handler —
  expected, not a finding.)

  **Same day: the send split one level finer, and the first reading names
  the step.** `send_rpc()` in `coap_transport_impl.hpp` now carries its own
  probe (enabled by `KYTHIRA_COAP_SEND_PROBE=1`, which this test sets),
  emitting one `[stall-probe] send_rpc token=… lock_wait_ms=… resolve_ms=…
  session_ms=… encode_pdu_ms=… coap_send_ms=…` line per send — the five
  places a synchronous stall could hide. First local run (4 cores, idle):

  ```
  lock_wait_ms=1186 resolve_ms=0 session_ms=0 encode_pdu_ms=0 coap_send_ms=0
  lock_wait_ms=298  …all others 0…
  lock_wait_ms=3586 …all others 0…
  ```

  **Every millisecond is `lock_wait_ms` — the client-wide `_mutex`, not the
  socket.** Which fits the structure exactly: the client's `_io_thread` holds
  that same mutex around a 20ms-*blocking* `coap_io_process()` call in a
  tight loop, so the lock is held for ~100% of wall time and a sender can
  only win it in the instant between unlock and relock. The `yield()` in
  that loop was an earlier round of exactly this starvation ("observed
  directly as multi-second per-call delays under concurrent load" — its own
  comment), and it narrowed the window without closing it: a non-fair mutex
  plus a ~100%-duty-cycle holder produces a geometric waiting-time tail,
  which is precisely the observed shape (min 40ms, median 20s, max 372s on
  CI; 35ms–3.6s locally on the very first instrumented run). The
  retransmission theory is dead — `coap_send_ms=0` in every sample.

  **The fix this points at — MADE and measured, August 12, 2026.** The
  client's `_io_thread` now holds `_mutex` only across `coap_io_process(ctx,
  COAP_IO_NO_WAIT)` (drains ready I/O in microseconds) and paces with a 5ms
  sleep *outside* the lock; the earlier `yield()` — a previous round of the
  same starvation that only narrowed the window — is gone with the blocking
  wait it was compensating for. The trade-off is stated at the loop: an
  incoming PDU can now wait up to 5ms for dispatch where the blocking call
  woke immediately — bounded response latency against an unbounded
  send-path stall.
  - **First instrumented local run after the change: `lock_wait_ms=0` on
    every send** (was 35ms–3.6s on the very first probe run), whole case
    84ms. The uniform `send_ms=5` remaining is the test's own deliberate
    5ms sleep inside that bracket, not a residual stall.
  - **Before/after per this file's own working rule** — 20 iterations each,
    same selection (`-L coap`), same runner class, release/clang++-18/x64
    (`coap-flake-measure` runs 31594502344 baseline @ `e2a6373`,
    31597565150 after): baseline failed **27 test-runs across four tests**
    (`coap_duplicate_detection_property_test` 45%,
    `coap_confirmable_message_property_test` 40%,
    `coap_thread_safety_property_test` 25%,
    `coap_negotiation_failure_test` 25%); after, **zero failures in any
    run**. A 45%→0/20 shift is ~6×10⁻⁶ under binomial noise — far outside
    the one-or-two-run band the rule says to ignore. The starvation was
    not just this stall's cause: it was carrying a broad share of the CoAP
    suite's flakiness.
  - The CI reading of `lock_wait_ms` that the entry above wanted first
    never arrived on its own terms — the probe only reaches CI logs on a
    *failure*, and no instrumented failure occurred between the probe
    landing and the fix. The 20/20-green after-measure stands in for it:
    the phenomenon the probe was built to attribute no longer occurs to
    attribute.

  Related but distinct: the backoff-tolerance flakes fixed in
  [#194](https://github.com/bit63-org/kythira/pull/194) were percentage bounds
  too tight for scheduler jitter (`error_handler_async_retry_property_test`,
  `raft_timeout_classification_property_test`). Same underlying environment,
  different defect — those were assertions that the runner was not busy, and
  they are now sized additively. This one is a budget being exhausted, and is
  not addressed by that change.

- **`ca_cluster_node_test` intermittent hang — fixed and verified (July 30,
  2026).** Root cause, found in commit `19b05e2` (July 29, 2026):
  `run_ca_cluster_node()`'s shutdown sequence joined `http_thread`,
  `election_timer`, `heartbeat_timer`, and `maintenance_thread` *before*
  calling `raft_node.stop()`. Every `submit_command()`/`read_state()`
  future is only ever resolved two ways: it completes normally, or
  `check_heartbeat_timeout()` calls
  `CommitWaiter::cancel_timed_out_operations()` on its next tick.
  `raft_node.stop()`'s `CommitWaiter::cancel_all_operations()` is the only
  other path that resolves a pending future, but it ran last, after every
  `join()`. If SIGTERM landed while `maintenance_thread` was blocked
  inside a `submit_command().get()` call (e.g. the leader-transition no-op
  commit in `ensure_signer()`/`maybe_bootstrap()`) and the commit could no
  longer land (this node losing quorum precisely because it and/or its
  peers were shutting down), with `heartbeat_timer` already stopped
  ticking by the time `maintenance_thread.join()` was reached, nothing was
  left running to ever unblock it — `maintenance_thread.join()`, and the
  whole process, hung forever. This matched the originally-documented
  symptom exactly (a follower `stop()`'d cleanly, the leader retrying
  `AppendEntries` against it forever, and the test's own `waitpid()` on
  the child never returning) but had not been connected to it at the time
  this entry was first written; the investigation described below (no
  `ptrace` access, ~12 attempts via `/proc/<pid>/task/*/wchan` alone)
  never found it. Fix: call `raft_node.stop()` immediately after
  `server->stop()`, before any thread `join()`, so a blocked `.get()` call
  is force-rejected right away instead of racing an already-stopped
  timeout mechanism. `cmd/chaos_node/main.cpp` was checked for the same
  pattern and doesn't have it (no `maintenance_thread`/HTTP handlers that
  ever block on `submit_command()`).
  **Verification** (July 30, 2026, `fix/ca-cluster-node-hang`): 25
  iterations of `ctest -j3 -R
  'ca_cluster_node_test|ca_cluster_node_rpc_tls_test|ca_cluster_node_rpc_tls_restart_test'`,
  each wrapped in `timeout --signal=KILL 120` — the same heavy concurrent
  load that originally triggered the ~1-in-12-15 hang rate. Zero hangs
  (zero `timeout`-forced kills) across all 25; two ordinary assertion
  failures under load (`certificate issuance failed with only 2 of 3
  nodes up`, a real but *different* quorum-timing flake, not a hang —
  each failing iteration's suite still completed normally afterward,
  confirming it isn't a recurrence of this bug). Also added defense in
  depth: `cluster_node_process::stop()` in all three test files now polls
  `waitpid(..., WNOHANG)` with a 30-second bounded timeout
  (`tests/ca_cluster_node_process_wait.hpp`'s `wait_for_exit_or_kill()`)
  instead of a plain blocking `waitpid()`, escalating to `SIGKILL` and
  raising a `BOOST_ERROR` if exceeded — so a *future* regression of this
  exact shutdown-ordering bug would surface as a diagnosable test failure
  instead of silently going back to an indefinite `ctest` hang.
  July 24, 2026 (kept for history): the resulting failure mode before the
  above fix — an abnormally-terminated test process orphaning a spawned
  `ca_cluster_node` child, which then held the test's stdout/stderr pipe
  open indefinitely and wedged `ctest`'s own output capture (turning one
  flaky test into a hung whole suite) — was fixed independently via
  `PR_SET_PDEATHSIG`, applied to all three files sharing this
  `posix_spawn`-based subprocess pattern. Verified via 10 further runs
  with no orphans left behind at the time; superseded in relevance by the
  root-cause fix above, but kept working alongside it.
  **Second path, fixed November 4, 2026.** The July reorder left a race:
  `node::stop()` keeps the node in the leader state, and
  `submit_command()`/`read_state()` only check that state, so a call that
  passed its leader check just before `stop()` registered its waiter
  after `cancel_all_operations()` had run. With the tick gone, nothing
  ever resolved it. IAM task 1 (PR #681) widened the window: the leader's
  maintenance thread now generates an RSA key between its read and its
  `submit_command()`, and property 17 SIGTERMs the leader right after
  start, when that first key is being made. CI showed it as "node 2 ...
  did not exit within 30s of SIGTERM; force-killed" (9 retry rescues,
  November 3-4). Fix: `stop()` calls `commit_waiter::close()`, which
  cancels everything and rejects any later registration at once;
  `start()` reopens it. Covered by Test 8 in
  `tests/raft_shutdown_cleanup_property_test.cpp`.

- **Folly decoupling is complete at the header level; two independent
  gaps remain out of scope** (July 24, 2026) — `future_default.hpp` no
  longer unconditionally pulls in Folly (`include/raft/future.hpp`)
  regardless of `KYTHIRA_DEFAULT_FUTURE_BACKEND`; ~20 production headers
  that hardcoded raw `kythira::Future`/`FutureFactory` (certificate/AWS/
  ACME providers, DNS peer discovery, RPC transports) were converted to
  `future_default`/`future_factory_default`; two genuinely non-future
  Folly dependencies masquerading as future-backend ones
  (`folly::Synchronized` in `peer2peer_replication.hpp`/
  `tcp_gossip_transport.hpp`, `folly::CPUThreadPoolExecutor` in
  `tcp_rpc.hpp`/`tls_tcp_rpc.hpp`) were replaced with portable
  equivalents (`kythira::synchronized<T>`, new
  `include/raft/synchronized.hpp`; `kythira::executor_default::submit()`,
  extending the existing `executor_default`). Verified for real: every
  affected header compiles under `KYTHIRA_FUTURE_BACKEND_STDEXEC` with
  `-H` header-tracing confirming zero Folly headers touched (not just "the
  Kconfig symbol allows it"), plus full `cmake --build` + `ctest` runs
  under all three backends (folly 389/394, stdexec 389/391, boost
  388/394 — only pre-existing, unrelated failures: the 5 documented
  LocalStack/real-EC2 tests, plus two timing-threshold-sensitive tests
  this sandbox's stdexec overhead trips that the same tests don't touch
  under folly/boost, both in files untouched by this work
  — `performance_equivalence_property_test.cpp`,
  `future_backend_benchmark_test.cpp`).
  Also found and fixed, mid-verification: `ldns/common.h` (`libldns`,
  used by the DNS peer-discovery headers and `acme_certificate_provider`'s
  DNS-01 challenge support) `#define`s `true`/`false` as plain macros
  with no `__cplusplus` guard, silently corrupting any C++20
  `concept`/`requires` code parsed afterward in the same translation unit
  — harmless standalone, but a real, reproducible compile break the moment
  a file pulls in both `<ldns/ldns.h>` and stdexec's headers (`"atomic
  constraint must be of type bool (found int)"`). Fixed with a defensive
  `#undef true` / `#undef false` immediately after every direct
  `<ldns/ldns.h>` include (7 files) — always safe in C++, since `true`/
  `false` are keywords regardless of macro state.
  **Two things deliberately left out of scope**, both documented directly
  in `CONFIG_FOLLY`'s own Kconfig help text: (1) roughly 30 test files call
  `folly::init()`/construct `folly::Init` for Boost.Test process bootstrap
  — a real Folly dependency, but entirely unrelated to which future
  backend is selected, so converting it isn't a "decouple the future
  backend" change; (2) the root `CMakeLists.txt` still gates
  `certificate_authority`, most of `examples/`, and the whole `tests/`
  subdirectory on `folly_FOUND` at the subdirectory level rather than
  per-target — meaning `CONFIG_FOLLY=n` today stops CMake from *probing*
  for Folly, but doesn't yet make those targets actually *buildable*
  without it, since the ~20-30 genuinely Folly-specific test files (by
  design, e.g. `folly_concept_wrappers_*`, `*_future_returning_callback_*`)
  are mixed into the same subdirectories as everything else. Restructuring
  that into fine-grained per-target gating across 100+ targets is a
  separate, much larger undertaking than this pass.

- **Gap 1 above (test-file `folly::init()` bootstrap) closed** (July 25,
  2026) — the "roughly 30 test files" estimate was low: a full grep found
  135 files calling `folly::init()`/constructing `folly::Init`, of which
  120 had no other Folly usage at all (the rest — `folly_concept_wrappers_*`,
  `*_future_returning_callback_*`, etc. — genuinely need Folly and were left
  untouched). Of those 120, 13 are `cmd/*/main.cpp` and `examples/*.cpp`
  standalone executables calling `folly::init()` in a real `main()` — out of
  scope, since that's legitimate production usage, not vestigial Boost.Test
  bootstrap. The remaining 106 (105 `tests/*.cpp` files plus the shared
  `tests/chaos/chaos_test_types.hpp` fixture) had their
  `FollyInitFixture`/`GlobalFixture`/`chaos_test_fixture` boilerplate gated
  behind `#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) &&
  !defined(KYTHIRA_FUTURE_BACKEND_BOOST)` — the same backend-conditional
  pattern used throughout the rest of the Folly-decoupling work — rather than
  deleted outright.
  Deletion was the first approach tried, and it was wrong: it broke 37 tests
  at runtime (`SIGABRT`, `"Singleton folly::Timekeeper ... requested before
  registrationComplete()"`). Under the Folly backend (still the project
  default), `kythira::future_default<T>` *is* `folly::Future<T>`, so any
  test that transitively touches Folly's async timer machinery — retry
  backoff delays in `error_handler.hpp`, `future_collector.hpp` timeouts,
  etc. — needs `folly::init()` to have run first, even though the test's own
  source never mentions `folly::` by name. A static grep for the literal
  string `folly::` in each file's own text (the heuristic used to classify
  "boilerplate-only" vs "genuinely needs Folly") can't see that transitive,
  runtime-only dependency, so it isn't a safe signal for whether the init
  call can simply be deleted. Caught by actually running the full test
  suite after the change (not just rebuilding), which is why that step is
  never skippable for this kind of change. The conditional-gating fix
  restores identical behavior under the Folly backend (still selected by
  default today) while genuinely removing the Folly dependency once
  `CONFIG_STDEXEC_BACKEND`/`CONFIG_BOOST_FUTURE_BACKEND` is selected instead.
  `tests/chaos/chaos_test_types.hpp`'s shared fixture needed hand-editing
  rather than the scripted pass, since it does double duty (`folly::Init`
  *and* `fiu_init(0)` fault-injection setup in the same constructor) — only
  the Folly half is gated, `fiu_init(0)` stays unconditional.
  `tests/minimal_network_test.cpp` (a standalone smoke-test `main()`, not a
  Boost.Test file at all) was left untouched for the same reason as the
  `cmd/`/`examples/` files.
  Verified with a full rebuild + the same label-filtered `ctest` subset the
  pre-commit coverage hook and CI both use
  (`-LE ^(slow|performance|verbose|benchmark|docker)$`,
  `--repeat until-pass:3`): 382/382 passed, 0 failed — confirmed via
  `ctest`'s own exit code and `Testing/Temporary/LastTest.log`, not just the
  wrapping shell pipeline's exit code (which had earlier masked the
  37-failure regression, since piping through `tee | tail` reports the exit
  code of `tail`, not `ctest`).
  Gap 2 (per-target `folly_FOUND` CMake gating across 100+ targets) remains
  deliberately out of scope, unchanged from the note above.

  **Re-verified August 10, 2026, and still closed** — recorded because a
  session handoff had it listed as outstanding work, which it is not. The
  documented probe (`-DCMAKE_DISABLE_FIND_PACKAGE_folly=ON
  -DKYTHIRA_DEFAULT_FUTURE_BACKEND=stdexec`) still configures cleanly: exit 0,
  no CMake error, 325 targets against the default build's 518, with 75 of the
  difference reported individually as `skipped (requires Folly)`. That last
  number is the point — the Folly-only targets are gated out *by name* rather
  than the configure failing on the first one, which is what gap 2 was about.
  What is left is only the two things the note above puts out of scope by
  design: HTTP/CoAP header-level decoupling, and the `examples/`/`cmd/*`
  executables whose own `main()`s call `folly::init()`.

  **Unrelated, found and fixed along the way**: the repo-root
  `vcpkg_installed/x64-linux` dependency cache (gitignored, local-only) had
  silent file-level corruption in three `boost/intrusive` headers
  (`pack_options.hpp`, `detail/mpl.hpp`, `detail/function_detector.hpp`) —
  stray characters inserted into macro definitions (e.g. `template< class
  (TYPE)>` instead of `template< class TYPE>`), breaking any target that
  pulls in Folly's futures headers. Root-caused by diffing against the
  known-good copy in `build-clang/vcpkg_installed`; fixed for good via a
  full `vcpkg install` reinstall from the manifest (binary-cache-backed, a
  few seconds) after moving the corrupted directory aside. That reinstall
  doesn't manage everything under `vcpkg_installed/`, though: the
  `libPocoDNSSD.a`/`libPocoDNSSDAvahi.a` static archives documented in
  README.md's ARM-support section are manually built and placed there by
  hand (DNSSD isn't a vcpkg feature), so they were lost when the corrupted
  directory was deleted rather than kept. The project's own graceful-
  degradation path (`POCO_DNSSD_FOUND=FALSE` when the archives are absent)
  handled it correctly once `build-clang` was reconfigured — the affected
  targets (`poco_peer_discovery*`, a handful of `coap_*` tests) simply
  disable that backend, exactly as an x86_64 host without the prebuilt
  archives already would. Rebuilding those archives from scratch, if ever
  needed, isn't documented anywhere yet — worth adding if this bites again.
  **Resolved (October 7, 2026):** the archives are no longer hand-built.
  `vcpkg-overlays/poco-dnssd` builds PocoDNSSD and its Avahi backend from
  `pocoproject/poco-dnssd` behind the opt-in `poco-dnssd` manifest feature
  (it needs `libavahi-client-dev` on the host), CMake finds it with
  `find_package(poco-dnssd CONFIG)`, and the DNS Discovery Build CI job
  builds `poco_discovery_node` and runs `poco_peer_discovery_unit_test`
  against a real `avahi-daemon`. That test's comments claim it runs without
  a daemon; it does not (every case that constructs a
  `poco_peer_discovery` throws `DNSSDException`), which is why CI starts one.

- **Gap 2 above (per-target `folly_FOUND` CMake gating) closed for
  `tests/`/`certificate_authority`** (July 25, 2026) — scoped empirically
  with a real probe build (`-DCMAKE_DISABLE_FIND_PACKAGE_folly=ON
  -DKYTHIRA_DEFAULT_FUTURE_BACKEND=stdexec`), the only reliable way to find
  what actually breaks rather than guessing from inspection. Three
  independent problems, found in that order:
  1. **The subdirectory-level gates were checking the wrong condition.**
     `certificate_authority`/`tests/`/three `cmd/*` groups were gated on
     `folly_FOUND` specifically, when the real requirement is "the
     *selected* future backend's dependency is satisfied" — not the same
     thing once a non-folly backend is chosen. Replaced with
     `KYTHIRA_FUTURE_BACKEND_AVAILABLE` (`folly_FOUND OR NOT
     KYTHIRA_DEFAULT_FUTURE_BACKEND STREQUAL "folly"`), reusing the
     invariant CMake already enforces via `FATAL_ERROR` for stdexec/boost
     when *they're* selected without being found. `examples/` and the 5
     `cmd/*` discovery-node/ca_cluster_node executables were deliberately
     left `folly_FOUND`-gated, not relaxed: every one of them calls
     `folly::init()` directly in its own `main()` to demonstrate/require
     real Folly usage, unlike `tests/`.
  2. **A handful of test targets silently ignored `KYTHIRA_DEFAULT_FUTURE_
     BACKEND` entirely.** `quorum_management_test`,
     `docker_quorum_manager_test`, `state_machine_commutativity_property_
     test`, `state_machine_crash_recovery_property_test`,
     `raft_multi_node_fixture_test`, `raft_cluster_initialization_unit_test`
     used a legacy hand-rolled `add_executable`/`target_link_libraries`
     pattern that never linked `network_simulator` (the target that
     carries the `KYTHIRA_FUTURE_BACKEND_STDEXEC`/`_BOOST` compile
     definitions) — meaning they always compiled `future_default.hpp`'s
     Folly branch regardless of which backend Kconfig actually selected. A
     latent, pre-existing bug (silently wrong under boost/stdexec even
     with Folly present) that gap 2's stress-testing surfaced as a hard
     failure instead. Fixed by adding `network_simulator` to each one's
     link libraries.
  3. **A real, substantial minority of tests are genuinely Folly-only by
     design**, not something to "fix": HTTP/CoAP transport tests
     (`include/raft/http_transport.hpp`/`coap_transport.hpp` hardcode
     `folly::Future<T>` as `future_template` — a real, header-level Folly
     dependency the original decoupling pass never covered, since that
     pass scoped to the Raft core and RPC transports, not HTTP/CoAP),
     Folly concept-wrapper tests (`folly_concept_wrappers_*`,
     `kythira_*_concept_compliance_*`, etc.), and cross-backend comparison
     tests that need Folly present to compare against
     (`future_backend_benchmark_test`, `cross_backend_concept_compliance_
     property_test`). Decoupling HTTP/CoAP transport from Folly the way
     the Raft core already is would be a separate, much larger feature —
     explicitly out of scope here. Instead, all 70 such targets (found by
     rerunning the probe after fixes 1–2 and reading off the real
     remaining failure list, not guessed up front) were wrapped in
     `if(TARGET Folly::folly) ... else() message(STATUS "...: skipped
     (requires Folly)") endif()` within `tests/CMakeLists.txt`, so they're
     cleanly skipped rather than hard-failing when Folly is absent.
  Verified clean on all three backends, each with Folly genuinely absent
  (`-DCMAKE_DISABLE_FIND_PACKAGE_folly=ON`) in a real (non-tmp) build
  directory — a first probe run under `/tmp/.../scratchpad/` produced two
  spurious failures (`complete_conversion_validation_property_test`,
  `namespace_consistency_property_test`) that turned out to be a
  source-root path-resolution artifact of that unusual nested location,
  not a real regression; both pass cleanly once built from a normal path,
  confirmed by rerunning from scratch: stdexec 244/247 passed (only
  `performance_equivalence_property_test`, an already-documented
  pre-existing stdexec-timing sensitivity), boost 245/247 passed (that
  same pre-existing test, plus `membership_change_leader_crash_property_
  test`, confirmed flaky rather than a regression by 4 clean standalone
  reruns immediately after). The default Folly-enabled build was also
  fully re-verified after all these changes: 382/382 passed, 0 failed —
  zero regressions for the common case.
  **Two things remain deliberately out of scope**: (1) decoupling HTTP/
  CoAP transport from Folly at the header level, the same way the Raft
  core already is — a separate, much larger feature, not "finishing" gap
  2; (2) `examples/` and the 5 standalone `cmd/*` production executables
  stay Folly-only, since their own `main()`s call `folly::init()` directly
  by design.

- **`three_way_http_transport_equivalence_test` segfaulted under
  ThreadSanitizer — FIXED** (July 30, 2026, PR #117 introduced the
  workaround; fixed shortly after) — this test passed cleanly under every
  ordinary CI leg but reproduced an identical SIGSEGV on two separate real
  runs of the `tsan` CI job (`.github/workflows/ci.yml`), roughly 2.1s in,
  with zero diagnostic output either time — not even Boost.Test's own crash
  handler fired, i.e. it crashed before `main()`'s test framework was
  running. Root cause: it was the only Folly-touching Boost.Test binary in
  the suite that never called `folly::init()`. Folly's registration-gated
  singletons — notably `folly::Timekeeper`, reached through the RPC future
  timeouts (`.get()` with an `rpc_timeout`) — abort if accessed before
  `folly::init()` runs `registrationComplete()`. As the only binary that
  combines the Beast (boost::asio) and Proxygen (Folly) transports in one
  process, its thread interleavings differ from the sibling
  `beast_*`/`proxygen_transport_test` suites, and TSan's perturbed pthread/
  TLS ordering turned that latent, timing-dependent abort into the
  output-less early crash (it fires from a background Folly/IO thread before
  Boost.Test's handler is in place, which is why no stack was printed). Fix:
  install the same `FollyInitFixture` (a `BOOST_GLOBAL_FIXTURE` constructing
  a `folly::Init`) that the ~118 other Folly-dependent tests already use, so
  Folly's singletons are registration-complete before any transport runs.
  The test is re-enabled in the `tsan` job (build target + `ctest -R`) so CI
  now verifies the fix holds, and it shares `tests/tsan_suppressions.txt`
  with the other suites.

- **`.kiro/specs/boost-beast-http-transport/tasks.md`'s Task 13 is now
  closed.** Both gaps this entry previously tracked are done:
  `max_request_body_size` is actually enforced (`server_session` reads
  through a `beast_http::request_parser` with `.body_limit()` set, returning
  413, with oversized-body and truncated-request coverage), and
  `tests/beast_transport_test.cpp` has been split into the
  one-file-per-concern layout (`beast_client_test.cpp`/
  `beast_server_test.cpp`/`beast_integration_test.cpp`/`beast_ssl_test.cpp`)
  the rest of the suite uses. A subsequent ThreadSanitizer pass over the
  split binaries closed four further pre-existing races.

- **`http_transport_impl.hpp`'s `make_future_with_exception` no longer
  slices derived exceptions.** It took `const std::exception&`, so
  `std::make_exception_ptr(e)` deduced `e`'s *static* type and reduced
  every `http_timeout_error`/`serialization_error`/`http_client_error`/
  `http_server_error` to a plain `std::exception` — discarding the derived
  type, its message, and `status_code()` across five call sites. Now
  templated on the concrete exception type
  ([PR #114](https://github.com/bit63-org/kythira/pull/114)), which also let
  `tests/beast_cross_transport_equivalence_test.cpp` drop its workaround and
  assert that both transports surface the same exception type and status
  code. The trailing `catch (const std::exception&)` fallback still deduces
  the base type by nature; that is the generic catch-all, not a typed-error
  path. See that spec's "Known Follow-ups" section for the fuller writeup.
- **FIXED September 9, 2026: the four multi-Raft TUs that killed the
  `Full suite (stdexec)` leg are in the `heavy_tu` job pool** (found by
  `.kiro/specs/oci-build-cache/`; measured and fixed the same day). **The
  diagnosis this entry previously carried was wrong, and how it was wrong is
  the part worth keeping.** It named `multi_raft_scale_test` and
  `multi_raft_driver_agreement_test`, because those are the targets ninja
  named at the objects the leg died at — 226, 236, 226, 226 (`-j3`) and 227
  (`-j2`) of 1115 — and a death point that holds steady across a changed
  parallelism setting looks like one translation unit rather than aggregate
  pressure. **Ninja's `[N/M]` counter on a non-smart-terminal is a completion
  index, not a start index**: it buffers an edge's output and prints the
  status line when that edge *finishes*. Those two were the last TUs to
  finish before the machine stopped making progress, not the ones that
  stopped it — and the stability across `-j2` and `-j3` is precisely what a
  completion index does, since what finishes last is fixed by declaration
  order rather than by parallelism.
  **What the logs say once read that way**: in job `102095938462` (run
  [34236640491](https://github.com/bit63-org/kythira/actions/runs/34236640491))
  `[226] multi_raft_scale_test` completed at 14:56:54 and the runner took a
  shutdown signal at 16:03:21 — 66 minutes later, with not one further edge
  completing. Differencing every `tests/` object in a configured tree against
  the ones that job actually completed leaves **exactly two**:
  `multi_raft_http_benchmark_test.cpp.o` and
  `multi_raft_performance_report.cpp.o`. Job `102104469816` (run
  [34239130419](https://github.com/bit63-org/kythira/actions/runs/34239130419))
  has the same signature — 523 edges done, the same two missing, then 94
  minutes of nothing — and on the last green cold run (job `101157909873`)
  those two did finish, 61 and 70 minutes after
  `multi_raft_driver_agreement_test`.
  **They are the three callers of `kythira_wire_multi_raft_bench()`**, which
  links Beast, Proxygen, cpp-httplib, Folly and protobuf into a translation
  unit that already instantiates the whole multi-Raft stack — the shape of
  `three_way_http_transport_equivalence_test`, and far worse: under stdexec
  two of them peak at **21,114 and 16,640 MiB** against 5,967 MiB for the
  pool's previous worst case. That pair is the whole failure in one line of
  arithmetic — 36.9 GiB against a runner's 16 GiB plus the 24 GiB swapfile
  this leg's Build step adds, and they are declared consecutively so `-j3`
  starts them together. Pool membership is now set inside that function, so a fourth
  caller is covered without anyone remembering; `multi_raft_scale_test`
  (4,044 MiB under stdexec, 1,593 under folly) is pooled at its own
  declaration. **`time -v`'s `ru_maxrss` could not have found this** — on a
  7.6 GiB box the three TUs above its resident ceiling report 6,599, 6,757 and
  6,594 MiB through it: three numbers within 3% of each other, and of an
  ordinary heavy TU, describing translation units that differ by a factor of
  three. The figures above are peak `max(VmRSS + VmSwap)` sampled from
  `/proc`, which for a TU that is *not* being evicted agrees with `ru_maxrss`
  to 0.4%. The compiler is not the explanation either: three existing
  pool members re-measured on the same box and compiler come out within 6% of
  the table's g++-13 figures in both directions.
- **FIXED September 10, 2026: the two translation units that cost 21,114 and
  16,640 MiB are split one `(transport × serializer)` pair per file, and now
  cost 2,570 and 2,557 MiB — the floor.** The entry below is kept as written,
  because the half of it that was wrong is worth more than the half that was
  right; what actually happened is at the end.

  **Two translation units in `tests/` cost 21,114 and 16,640 MiB, and over an
  hour each, to compile under the stdexec backend; pooling only bounds them.**
  `multi_raft_http_benchmark_test`, `multi_raft_performance_report` and
  `multi_raft_driver_agreement_test` each instantiate the multi-Raft stack
  against Beast, Proxygen and cpp-httplib at once (see
  `kythira_wire_multi_raft_bench()`), and stdexec's sender types multiply what
  that costs. Isolating the backend on one box and one compiler,
  `multi_raft_driver_agreement_test` is 7,254 MiB under stdexec against 3,857
  under folly, and the two benchmark TUs are 21,114/6,247 and 16,640/6,057 — a
  1.9 to 3.4x multiplier. Note both are above 5,967 MiB (the heaviest
  previously-pooled TU in the tree) even under folly, which is why membership
  is unconditional rather than gated on the backend. On run
  [34350454484](https://github.com/bit63-org/kythira/actions/runs/34350454484)
  the `Coverage (clang++-18)` leg compiled all 542 TUs **cold, with no compiler
  cache, on a 16 GiB runner whose swapfile that job deletes** — and all four of
  these targets went through within 90 seconds of each other. That is the
  counter-evidence this repo already had on file ("a fully cold build is
  survivable"), and the explanation is simply that the leg is folly.
  The `heavy_tu` pool stops them running concurrently, which is what they were
  doing on the last green cold run — overlapping for most of an hour apiece —
  but a serialised chain that now contains a 20-GiB and a 16-GiB compile is
  still the critical path of any cold stdexec build.

  **Checked September 10, 2026, and one of the two directions this entry
  proposed does not survive the check.** It offered "building the two
  benchmark/report targets — which CI's label filter excludes from `ctest`
  anyway — only on the legs that run them", and that parenthesis is **false
  for the heavier of the two**. `multi_raft_http_benchmark_test` has a
  *second* `add_test` entry, `multi_raft_regression_tier`, carrying
  `multi-raft;regression` — neither label matches
  `^(slow|performance|verbose|benchmark|docker)$` — added by
  `.kiro/specs/multi-raft-performance/` Requirement 12 for exactly this
  reason, because "correctly excluded" had quietly become "never checked".
  It runs on **every** leg: run
  [34372263368](https://github.com/bit63-org/kythira/actions/runs/34372263368),
  test #204, passed in 15.15 s on `Full suite (stdexec)` and 15.83 s on
  `Build & Test (g++-13, x64)`. The 21,114 MiB TU is not droppable from any
  leg.

  The parenthesis **is** true of `multi_raft_performance_report`. Its only
  entry, `multi_raft_performance_report_smoke`, carries
  `performance;benchmark`, and `ci.yml` has no `-L` include filter anywhere
  to opt it back in — six `-LE` exclusions and nothing else — so no CI leg
  ever runs that binary. But that is the whole difficulty rather than the
  opening: **compiling it is the only check CI has on it**, so "build it
  only where it runs" means "never build it in CI", and a 658-line binary
  stops being compile-checked to save a compile. The narrower version worth
  weighing instead is to build it on the folly legs, where it measures
  6,057 MiB, and not on the stdexec leg, where it measures 16,640 — the
  stdexec-specific exposure being small because
  `multi_raft_http_benchmark_test` still compiles under stdexec through the
  same `kythira_wire_multi_raft_bench()` wiring and the same workload
  header.

  **That leaves splitting the transport matrix as the only direction that
  helps the target which cannot be dropped**, the way `cmd/multi_raft_node`
  already was: its `main.cpp` went from 10,974 MiB to 1,509 by moving each
  `(transport × wire serializer)` instantiation into its own translation
  unit behind the non-template declarations in `host_runners.hpp`. The
  benchmark test has **eight** distinct instantiations to that host's four
  — `beast_http_transport<json>` (15 call sites),
  `beast_http_transport<cbor>` (2), `cpp_httplib_transport<json>` (2), and
  one each of `proxygen_http_transport<json>`,
  `beast_http_transport<protobuf_serializer>`,
  `beast_http_transport<ion>`, `cpp_httplib_transport<protobuf_serializer>`
  and `cpp_httplib_transport<cbor>` — plus `smoke_test<Transport>`. The
  seam already exists: every call goes through `measure<Transport>(spec)`,
  a two-line wrapper over `kythira::testing::throughput_row<Transport>` /
  `read_row<Transport>`.

  **Read the value against the build cache before spending the effort, and
  note it has fallen since this entry was filed.** "The critical path of
  any cold stdexec build" is still accurate, but a cold stdexec build is no
  longer what an ordinary branch does — sccache's objects live in the OCI
  bucket keyed by the compilation rather than by the ref, so a brand-new
  ref inherits `main`'s. That Build step is 3–4 minutes warm against
  114–170 cold, and reaching the cold figure now takes a change that
  genuinely misses the binary cache. This is a real cost on a rare path,
  not a recurring one.

  **Done, and the sizing above was one short — there are nine pairs, not
  eight, because the report binary names `fabric_transport` and the suite
  reaches it too.** `tests/bench_rows/` holds one file per pair, declared in
  `tests/multi_raft_bench_row_runners.hpp` exactly as `host_runners.hpp`
  declares the host's four. Both consumers link one static library rather
  than compiling the sources twice, which is a gain `cmd/multi_raft_node` did
  not have to make: **seven of the nine pairs are named by both**, and only
  cpp-httplib/CBOR and cpp-httplib/protobuf belong to the suite alone.

  Measured before and after in one session, on one box, one compiler, folly,
  `-DKYTHIRA_COMPILER_LAUNCHER=none`, peak `max(VmRSS + VmSwap)` from
  `/proc`:

  | Translation unit | before | after |
  | --- | --- | --- |
  | `multi_raft_http_benchmark_test.cpp` | 6,285 MiB | **2,570 MiB** |
  | `multi_raft_performance_report.cpp` | 6,032 MiB | **2,557 MiB** |

  The "before" column re-derives September 9's 6,247 and 6,057 to within
  0.6% and 0.4%, which is what licenses reading the two columns against each
  other. **2,557 is the floor, not merely an improvement**:
  `bench_rows/beast_ion.cpp` compiles to *nothing* in a build without the ion
  feature and still costs 2,555 MiB in precompiled header and includes, so
  those two files are now as cheap as a translation unit in `tests/` gets.
  The nine new files land at 2,555–3,807 MiB, so **the pool's worst member is
  3,807 again** — below `three_way_http_transport_equivalence_test` at 5,955,
  which is where it sat before these two were ever added to the pool. Both
  binaries have left the pool; they no longer qualify.

  **What this does not claim.** Total compiler work is not reduced — nine
  stack instantiations still happen, and sharing the library is what keeps it
  from being sixteen. What changes is that a serialised chain containing a
  21-GiB and a 16-GiB compile is no longer the critical path of a cold
  stdexec build, because neither compile exists. And per
  [#332](https://github.com/bit63-org/kythira/pull/332)'s re-pricing, a cold
  stdexec build is itself now a rare path rather than what an ordinary branch
  does.

  The other direction this entry weighed — building the report binary only on
  the folly legs — is **not** taken and is no longer worth taking: at 2,557
  MiB it is an ordinary translation unit, and dropping it from a leg would
  trade its only compile check for nothing worth having.

---

## Remaining Work (All Optional)

### Build Tooling

- [ ] **Over-wide Folly gates found by the no-folly CI job.** The job
  (ci.yml, `configs/ci_no_folly_defconfig`) drops the tests
  `configs/no-folly-test-allowlist.txt` lists relative to
  `ci_full_defconfig`, each with a reason. The stdexec and Boost backend
  suites now sit outside tests/CMakeLists.txt's `if(TARGET Folly::folly)`
  block, leaving inside only the four that compare a backend with the Folly
  one. November 2026 un-gated 44 more: the CoAP, HTTP and negotiation
  suites that only named `folly::Executor` / `folly::CPUThreadPoolExecutor`
  as a never-invoked `executor_type` (now `int` or
  `kythira::executor_default`), the CoAP suites on
  `include/raft/test_types.hpp` (now `future_default` / `promise_default`),
  and suites with no Folly use at all. Three the list called "no direct
  Folly" really test `kythira::Future` from raft/future.hpp, which includes
  Folly unconditionally, and stay gated with that reason. `tests/chaos/`
  and `tests/docker_chaos/` moved out of the Folly block too (16 suites),
  as did the Alibaba component tests (4) and the in-process Redis gateway
  suites (6). Then the daemons whose `main()` called `folly::Init`
  (`cmd/ca_cluster_node`, `redis_gateway_node`, the Kinesis daemon,
  `cmd/multi_raft_node`) switched to `kythira::process_init`
  (`include/raft/process_init.hpp`), which runs `folly::Init` only where
  Folly is linked, and they and the 21 suites that run them left the gate.
  The rest of the daemons followed: `chaos_node`, the Poco, DNS and DNS-SD
  discovery nodes and `multi_raft_bench` lost their `folly_FOUND` gates (as
  did the docker-chaos image targets that stage them), and `kythira_node`,
  `iam_node`, `kms_node`, `hsm_node`, `ledger_node` and
  `dynamodb_gateway_node` traded their own `folly::Init` guards for the
  shim. No daemon `main()` calls `folly::Init` directly any more, and the
  Redis gateway's image targets dropped the `folly_FOUND` they had kept
  after the daemon lost its own. Five suites whose only Folly use was a
  `folly::Init` fixture (`minimal_network_test`, the libcoap, libnyoci and
  cantcoap `node<Types>` suites and `multi_raft_coap_test`) now construct
  the shim instead and left the gate too.
  What remains are the examples and the suites that use Folly by name. Un-gating one means building and running it on the
  Boost backend, then deleting its allowlist line in the same change (the
  checker rejects stale lines).

- [x] **clang-format integration** — `.clang-format` config (Google base, 4-space
  indent, 100-col); CMake `format`/`format-check` targets; pre-commit hook
  checks staged files first; `SKIP_FORMAT_CHECK=1` escape hatch
- [x] **clang-tidy integration** — `.clang-tidy` config with `WarningsAsErrors: "*"`;
  CMake `static-analysis`/`static-analysis-fix` targets; pre-commit opt-in hook
  step; zero findings across the full tree, gated in CI since October 2026 by
  ci.yml's six-shard `static-analysis` job (it had drifted to 873 findings
  while nothing ran it)
- [x] **Code coverage** — CMake `ENABLE_COVERAGE` option using Clang/LLVM
  source-based instrumentation (`llvm-profdata`/`llvm-cov`, switched from an
  earlier gcovr approach that undercounted template-heavy headers via
  COMDAT folding), HTML reports, pre-commit ratchet hook, and a dedicated CI
  coverage job (`coverage_floor.txt` — the authority for the current value);
  code-coverage spec now 20/20 tasks complete.
  **Who may write the floor:** only a human, and only from a green CI Coverage
  job's figure. The pre-commit hook gates against the floor but does not raise
  it. It used to, from a *local* measurement, and also `git add`ed the file —
  so the floor ratcheted to local highs that CI's lower measurement could never
  meet, landing inside unrelated commits (87.12 → 89.09 in `6326305`, a commit
  about core dumps). That put the floor above the measured figure with only the
  0.50pp tolerance holding CI green. Re-baselining by hand had already been
  tried once (`f616679`, "one-time"); it recurred within six days, because the
  correction never touched the mechanism. Both are fixed now — do not restore
  the auto-raise as a convenience.
  **What is measured:** column 7 of `llvm-cov report`'s TOTAL row, which is
  **function** coverage, not line coverage (column 10, ~2 points lower). The
  job summary and PR comment used to label it "Line coverage"; they no longer
  do. If you change the enforced column, change both the label and this entry.
- [x] **API documentation (Doxygen) — now an actual gate.** `Doxyfile` +
  a `docs` CI job that builds the site and a `docs-deploy` job that publishes it
  to GitHub Pages. Both halves used to be inert, in the two ways that compound:
  the job was `if: github.event_name == 'push'`, so it **never ran on a pull
  request** (that is the "skipped `docs` check" people kept seeing, routinely
  misread as "the runner has no Doxygen" — it always had), and `WARN_AS_ERROR`
  was `NO`, so `doxygen` exited 0 regardless. It could not run where it would
  block a regression, and could not have failed if it had. The tree had
  accumulated **69 unnoticed warnings**; it is at **0** now, with
  `WARN_AS_ERROR = FAIL_ON_WARNINGS` holding it there.
  **`FAIL_ON_WARNINGS`, not `YES`:** `YES` stops at the first warning, so a run
  would reveal one problem per push. `FAIL_ON_WARNINGS` prints all of them and
  then exits non-zero.
  **The trap that cost the most to find, and will recur:** `JAVADOC_AUTOBRIEF`
  ends the brief at the first period — *including a period inside a code span*.
  `` `_acme-challenge.<ip>.` `` in `acme_certificate_provider.hpp` therefore had
  its generated `<tt>` open and close tags split across the brief/detail
  boundary, for 5 warnings whose text (`</tt>` unmatched) points nowhere near
  the cause. Escaping the angle brackets does nothing; an explicit `@brief` is
  the fix. Any doc comment whose first sentence contains `` `a.b` `` has this.
  **Two other shapes worth knowing:** `template<> struct std::hash<X>` at global
  scope is unresolvable to Doxygen 1.9.x ("Internal inconsistency: scope for
  class ... not found!") — reopen `namespace std` instead, which is equally
  valid C++ (`network_simulator/types.hpp`); and `@param x` cannot match a
  parameter whose name is commented out as `/*x*/`.
  **README links:** markdown links to `.md` files outside `INPUT` become
  unresolvable `\ref`s **and render as dead text on the published site**. Fixed
  by pointing them at absolute `https://github.com/bit63-org/kythira/blob/main/…`
  URLs, which work from both GitHub and Pages. Do **not** "fix" this by adding
  `doc/` and `.kiro/` to `INPUT`: measured, that resolves README's 45 but
  imports ~40 warnings of those files' own broken links — 92 total against 58, a
  net loss. Intra-README `#anchor` links need `MARKDOWN_ID_STYLE = GITHUB`.
- [x] **CI reliability (flaky build-and-test/coverage jobs)** — `ca_cluster_node_test`
  (real multi-process Raft cluster, flaked under `ctest -j$(nproc)` CPU
  contention) now retries via `--repeat until-pass:3` and is isolated from
  co-scheduling via `PROCESSORS 4`; coverage floor check has a 0.50pp
  tolerance band for CI run-to-run measurement noise; coverage job's
  disk-reclaim step widened after intermittent "No space left on device"
  link failures.
  **August 10, 2026 — `grpc_transport_integration_test` port race, fixed.**
  It bound a fixed counter from 50751, one port per scenario. That avoided
  collisions between its own scenarios but nothing else, and **50751 is inside
  Linux's default ephemeral range (32768-60999)**, so the kernel could hand the
  same port to an unrelated process as a source port. It did, on `main` at
  `7d9f51c`: `mutual_tls_end_to_end` (6th scenario, port 50756) failed with
  "Address already in use" on all three `--repeat until-pass:3` attempts,
  because a squatter outlives a retry — **retry cannot rescue a bind
  collision**, which is worth knowing before adding `until-pass` to anything
  port-bound.
  Fixed by binding **port 0** and reading the kernel's choice back through the
  new `grpc_server::bound_port()`. Moving the constant elsewhere would only
  narrow the window: any port picked before the bind can be taken before the
  bind happens. Port 0 is the only version with no window at all.
  Verified with a control rather than a green run: a squatter holding
  50751-50760 makes the **old** binary fail with exactly the CI message
  (`failed to bind 127.0.0.1:50751`, exit 201) while the new one passes under
  identical conditions.
  **Swept the rest of `tests/`, and the sweep corrected its own first answer.**
  An initial numeric grep suggested "~11 other literals inside the ephemeral
  range"; that number was wrong and is recorded here only because it is the kind
  of wrong that looks authoritative. It counted CoAP *option numbers* (60000),
  buffer sizes, and the range bounds `32768`/`60999` quoted inside comments
  explaining the hazard. Filtering to identifiers actually used as bind ports
  leaves **two**, both in `ion_http_coap_end_to_end_test.cpp` (57931, 58231),
  now on port 0 as well. Everything else binds either port 0 already or a
  literal below 32768 (5683-9090, 18xxx), where the kernel cannot hand it out;
  `coap_event_logging_property_test.cpp`'s 61050 is above the range and
  client-only. Those remain hand-allocated, so `grep tests/*.cpp` before taking
  a new one.
  **Neither of the two could have failed CI**: `ION_SERIALIZER` is off in every
  CI job (see the note in `configs/ci_full_defconfig`), so that test is never
  built there. It was fixed because it still runs for anyone who enables ion
  locally — verified by configuring a local ion build, not by reasoning.
  Closing them needed `cpp_httplib_server::bound_port()`, which did not exist;
  `coap_server` and now `grpc_server` both had one. Adding it meant binding
  before the server thread starts instead of inside it, which had a second
  payoff: a bind failure used to flip `_running` to false from inside the thread
  and let `start()` return as if it had worked, so the old binary **SIGABRTs**
  under a squatter where the new one throws `http_transport_error`.
  **The sweep's scope was wrong too, and CI said so within the hour.** It looked
  at `tests/` only. `examples/` also registers its programs as ctest tests via
  `add_raft_example()`, and `grpc_transport_example.cpp` held **51701/51702** —
  both inside the ephemeral range. `main` at `beb5c94` went red on
  `Build & Test (clang++-18, x64)` with "Address already in use" on 51702, three
  attempts out of three: the same defect as the one just fixed, in the directory
  the sweep did not look at, found the same day. Both are now port 0 via
  `bound_port()`. Everything else under `examples/` is 5683-9090, below the
  range. **When sweeping for port literals, `grep tests/ examples/` — a ctest
  entry does not have to live in `tests/`.**
- [x] **stdexec future backend** — a second, `stdexec` (P2300 sender/receiver)
  backed `Future`/`Promise`/`Try`/`Executor` implementation alongside the
  default Folly one, for new code wanting direct access to `stdexec`
  schedulers/algorithms; `include/raft/future_stdexec.hpp`, backend
  selection via `KYTHIRA_DEFAULT_FUTURE_BACKEND` CMake option
  (`include/raft/future_default.hpp`); spec at
  `.kiro/specs/stdexec-future-backend/`; 52/52 tasks complete;
  found and fixed a real GCC 13 `-O2`/`-O3` miscompilation of
  `exec::any_sender`'s small-buffer-optimized move constructor along the
  way (`-fno-strict-aliasing` for GCC builds, `clang++-18` unaffected).
  **Update, July 24, 2026**: "no existing production call site converted"
  above is now stale — see that day's `CHANGELOG.md` entry. Production Raft/
  RPC code and the full test suite were converted to `future_default` and
  now run cleanly under this backend end to end (373/373 `ctest`); the
  conversion surfaced and fixed a real double-execution bug in this
  backend's `thenTry` Future-returning overload and a widespread
  discarded-continuation footgun (`kythira::Future<T>::detach()` added to
  address it). Folly remains the default and a required dependency
  regardless.
- [x] **boost future backend** — a third, `boost::thread`-backed
  `Future`/`Promise`/`Try`/`Executor` implementation alongside the default
  Folly one and the `stdexec` one, for new code wanting the
  `boost::asio`-backed timer primitives (`delay`/`within`) without pulling
  in Folly's Timekeeper; `include/raft/future_boost.hpp` (guarded behind
  `KYTHIRA_HAS_BOOST_FUTURE`), backend selection via
  `KYTHIRA_DEFAULT_FUTURE_BACKEND=boost` CMake option
  (`include/raft/future_default.hpp`); spec at
  `.kiro/specs/boost-future-backend/`.
  **Update, July 24, 2026**: "no existing production call site converted"
  above is now stale — see stdexec's update note just above and that day's
  `CHANGELOG.md` entry; the same conversion covered both backends together.
  Also found and fixed two real bugs specific to this backend
  (`collectAnyWithoutException<void>` and a `nullptr`-`exception_ptr`
  crash in `set_exception_from_std`) and one missing overload
  (`makeReadyFuture(T value)`). Folly remains the default and a required
  dependency regardless. A Phase 0 spike (throwaway
  compile against the real vendored Boost headers) found `BOOST_THREAD_
  PROVIDES_EXECUTORS` is gated on `BOOST_THREAD_VERSION>=5`, not `>=4` as
  originally assumed from source inspection alone — defined explicitly
  alongside `BOOST_THREAD_VERSION=4` instead; also found `boost::
  exception_ptr` is a distinct type from `std::exception_ptr` whose
  implicit converting constructor compiles but silently breaks rethrow,
  requiring a genuine catch-and-rethrow bridge at every exception boundary;
  two property-test binaries (31 cases) plus an extended
  `backend_non_interference_compile_fail_test.cpp` (now unconditional
  rather than `stdexec_FOUND`-gated, since it needs to validate Folly-only,
  boost-only, stdexec-only, and both-enabled configurations)
- [x] **Remove unused includes** — `http_transport_impl.hpp`'s own
  `#include <future>` was provably redundant (it includes
  `raft/http_transport.hpp` first, which already includes `<future>`
  unconditionally); `simulator_impl.hpp` had two genuine literal
  duplicates (`#ifdef FOLLY_FUTURES_AVAILABLE #include <folly/futures/
  Future.h> #endif` appeared twice back to back, `#include <thread>`
  appeared twice). Verified by building representative consumers of
  both headers.
- [x] **Folly CMake detection** — confirmed by actually building with
  Folly hidden (`-DCMAKE_DISABLE_FIND_PACKAGE_folly=ON`) that
  `certificate_authority`, all of `examples/`, and the overwhelming
  majority of `tests/` transitively require Folly via
  `include/raft/future.hpp` (no `#ifdef` of its own) but weren't gated
  on `folly_FOUND`, so a Folly-absent configure looked fine (just a
  mild warning) until the build itself died deep inside a confusing
  `GLOG_EXPORT` error with no indication Folly was the real cause. All
  three now gated at the top level; full build with Folly hidden
  completes cleanly (exit 0) instead of failing catastrophically; no
  regression in the normal (Folly present) configuration
- [x] **Kconfig integration** — a declarative front end (via
  [Kconfiglib](https://github.com/ulfalizer/Kconfiglib), the same
  configuration language as the Linux kernel/Zephyr/Buildroot/coreboot)
  layered over the ad hoc per-dependency `find_package`/`KYTHIRA_HAS_*`
  pattern: a root [`Kconfig`](../Kconfig) file declaring every optional
  dependency (OpenSSL, HTTP transport TLS, CoAP transport, EDHOC, DNS/Poco
  peer discovery, the AWS SDK core and ACM Private CA components, libssh2,
  libfiu, and the stdexec/boost future backends) with `depends on`
  constraints (`AWS_ACM_PCA` needs `AWS_SDK`, `EDHOC` needs `COAP_TRANSPORT`,
  `HTTP_TRANSPORT_TLS` needs `HTTP_TRANSPORT` and `OPENSSL`);
  `scripts/kconfig/genconfig.py` translating a resolved `.config` into
  `build/generated/autoconf.cmake` (`KCONFIG_<NAME>` variables) and
  `build/generated/kythira/autoconf.hpp` (the existing macro names,
  unchanged, so no `#ifdef` call site needed to change); `cmake/Kconfig.cmake`
  wiring those into the root `CMakeLists.txt` via two new macros
  (`kythira_find_optional()` for single-call dependencies,
  `kythira_kconfig_gate()`/`kythira_kconfig_require()` for the hand-written
  multi-step ones: libcoap, libldns, libfiu, Poco DNSSD, the AWS ACM PCA
  two-step re-probe); `menuconfig`/`guiconfig`/`savedefconfig`/
  `kconfig-check` CMake targets; checked-in `configs/ci_full_defconfig` and
  `configs/minimal_defconfig`. `KYTHIRA_KCONFIG_STRICT=ON` turns "wanted but
  not found" from a silent skip into a hard `find_package(... REQUIRED)`-
  style configure failure — verified directly by selecting `CONFIG_EDHOC=y`
  with the `lakers` vcpkg feature genuinely not installed in this
  environment and confirming CMake's own standard not-found error fires,
  naming `lakers`. folly, Boost, and stdexec deliberately stay outside
  Kconfig's control (hard-required or already-unconditionally-probed, per
  the design doc's "Kconfig expresses intent; CMake still does detection"
  principle) — only genuinely optional dependencies are gated. Zero-config
  behavior (no `-DKYTHIRA_KCONFIG`, no prior `menuconfig`) is byte-for-byte
  unchanged from before this feature, verified both with and without
  `kconfiglib` installed by diffing the full `cmake --build --target help`
  target list against a pre-Kconfig baseline configured from the same
  `vcpkg_installed/` tree — identical apart from the four new Kconfig
  targets themselves. `configs/ci_full_defconfig` deliberately leaves
  `CONFIG_COVERAGE` at its default (off) despite selecting every other
  optional feature: forcing it on would require Clang and
  `CMAKE_BUILD_TYPE=Debug` project-wide, breaking the g++-13 CI jobs that
  also apply this defconfig — coverage remains a separate build variant
  with its own dedicated CI job and direct `-DENABLE_COVERAGE=ON`, verified
  to produce identical `ENABLE_COVERAGE` cache state whether set that way or
  via `CONFIG_COVERAGE=y`.

### New Transport Implementations

- [x] **Boost.Beast HTTP transport** — a second `network_client`/
  `network_server` implementation alongside cpp-httplib
  (`include/raft/beast_http_transport.hpp`), driven by a caller-owned
  `boost::asio::io_context` (this project's first genuinely asynchronous
  transport); connection pooling with per-connection `net::strand`,
  configurable timeouts, TLS (mutual and server-only) with hot reload,
  cross-transport equivalence tests against cpp-httplib; spec at
  `.kiro/specs/boost-beast-http-transport/`
- [x] **Proxygen HTTP transport** — a third `network_client`/
  `network_server` implementation (`include/raft/proxygen_http_transport.hpp`),
  backed by Meta's Proxygen driven directly by Folly's `EventBase`/
  `IOThreadPoolExecutor`; connection-to-thread pinning falls out of
  Proxygen's own architecture rather than requiring a manually-built
  `net::strand` equivalent; adds an optional Folly-native fast path
  (Requirement 16) that skips the generic `kythira::promise_default<T>`
  bridge entirely when `KYTHIRA_DEFAULT_FUTURE_BACKEND=folly` (this
  project's default) by wrapping a `folly::Promise<T>` directly into
  `kythira::Future<T>` — a shortcut neither cpp-httplib nor Beast has any
  equivalent of, since neither is built on Folly internally; TLS (mutual
  and server-only, via `folly::SSLContext`/`wangle::SSLContextConfig`)
  with hot reload; three-way cross-transport equivalence tests against
  cpp-httplib and Beast; see
  `doc/http_transport_performance_comparison.md` for measured
  cpp-httplib-vs-Beast-vs-Proxygen throughput/latency numbers; spec at
  `.kiro/specs/proxygen-http-transport/`

### Protocol Completeness

- [x] **Peer-to-peer log replication (gossip catch-up)** — opt-in
  `peer2peer_replicator_type` extension so a lagging member pulls missing log
  entries from another member that already has them instead of exclusively
  from the leader, addressing the single-leader `replicate_to_followers()`
  fan-out bottleneck for catch-up scenarios (rolling restarts, healed
  partitions, bursty joins); leader remains sole commit authority (no change
  to `_commit_index`/election safety), no-op default (`no_op_peer2peer_replicator`)
  preserves today's leader-only behavior exactly, activates only for catch-up
  (steady-state replication unchanged); the replicator's own peer set tracks
  `node<Types>::cluster_members()` — the replicated log's core cluster
  membership (`_configuration.nodes()`, unioned with `old_nodes()` during
  joint consensus, excluding learners) — pushed via `sync_peer2peer_membership()`
  at every `_configuration` mutation site, not separately maintained
  configuration; spec at `.kiro/specs/peer2peer-log-replication/`;
  21 tasks across 4 phases complete
- [x] **Peer-to-peer gossip transport** — `tcp_gossip_peer2peer_replicator`,
  a real anti-entropy gossip implementation (randomized push-pull digest
  exchange, Cassandra/Dynamo-style, not SWIM — Raft's own election timeouts
  already cover liveness detection) of the `peer2peer_replicator` concept
  above; self-contained TCP listener + background gossip thread,
  independent of the Raft RPC transport (`network_client_type`/
  `network_server_type` untouched); current membership comes exclusively
  from `sync_peer2peer_membership()` (driven by the log, per the spec above),
  never separately configured — only node-ID-to-address resolution
  (`address_book`) remains static, since addresses aren't log data; depends
  on `.kiro/specs/peer2peer-log-replication/`; test strategy deliberately
  avoids subprocess-spawning tests (single-process, real-TCP, multi-instance
  instead) after `ca_cluster_node_test` was diagnosed as this project's
  dominant CI-flake source; spec at `.kiro/specs/peer2peer-gossip-transport/`;
  14 tasks across 4 phases complete
- [x] **Membership change (add/remove server)** — joint consensus (Raft §6):
  log entry type discriminant, leader append of C_old+new, joint quorum
  (commit-index and election), `apply_committed_entries()` config-entry
  handling, C_new append after joint commit, leader step-down on
  self-removal, follower configuration update and truncation revert, node
  recovery on restart (log/snapshot/config reload); property tests for add
  server, remove server, and leader-crash-mid-change; spec at
  `.kiro/specs/membership-change/`; 20 tasks across 7 phases complete
- [x] **Node bootstrap** — `peer_discovery` concept + `ClusterJoin` RPC so a fresh
  node can locate an existing cluster and request membership without out-of-band
  `set_cluster_configuration()` calls; spec at `.kiro/specs/node-bootstrap/`;
  20 tasks across 7 phases complete; `no_op_peer_discovery` default preserves all
  existing behaviour; includes `rfc1035_peer_discovery`, `rfc2136_ldns_discovery`,
  `coap_multicast_peer_discovery` adaptors; 6 property tests + 14 unit tests +
  12 chaos tests; `register_node` ordering bug fixed (set `_self_address` after
  successful `send_update`)
- [x] **`poco_peer_discovery`** — registers and discovers nodes via the platform
  DNS-SD daemon (Avahi on Linux) using Poco DNSSD; TXT-record freshness with
  background renewal thread; Docker scenario test (`docker-poco-discovery-tests`);
  spec at `.kiro/specs/dns-peer-discovery/`
- [x] **`rfc2136_dns_sd_discovery`** — DNS-SD over unicast DNS via RFC 2136; publishes
  PTR + SRV + TXT records per node; background fresher thread renews `fresh_until`
  TXT field so stale entries from crashed nodes expire; 6 unit tests + 4 chaos tests;
  Docker scenario test (`docker-dns-sd-discovery-tests`) with BIND9; spec at
  `.kiro/specs/dns-peer-discovery/`
- [x] **`rfc6763_peer_discovery`** (partial) — SRV-query-only peer discovery via a
  single RFC 6763 SRV query at the cluster-level service name; building block for
  `rfc6763_ldns_peer_discovery`; spec at `.kiro/specs/dns-peer-discovery/`
- [x] **`rfc6763_ldns_peer_discovery`** (full) — registers PTR + instance SRV +
  cluster-level SRV (one RFC 2136 UPDATE to the cluster zone) + domain-level SRV
  (a second UPDATE to the domain zone) per node; delegates `find_peers` to the
  embedded `rfc6763_peer_discovery` with self-filtering; registration state is
  only committed after both UPDATEs succeed so a partially-failed registration
  leaves the destructor's cleanup a true no-op instead of attempting a real
  network DELETE with no configurable resolver timeout; deletes always use RFC
  2136 §2.5.4 delete-specific-RR (exact owner/type/rdata) so removing one
  node's entry never disturbs other live nodes sharing the same PTR/SRV
  RRset; spec at `.kiro/specs/dns-peer-discovery/`, now fully complete (all 6
  tasks, including the out-of-scope `rfc2136_dns_sd_discovery` addition)

### Certificate Management

- [x] **Certificate authority framework** — in-process `certificate_authority`
  (root CA generation, leaf issuance, revocation/CRL, `from_existing()`),
  `temp_cert_files` RAII helper, `ca_service` CLI (oneshot Docker/Podman
  provisioning + `--serve` HTTP API mode with `local`/`aws-acm-pca`
  providers); spec at `.kiro/specs/certificate-authority/`; 35 tasks complete
- [x] **`aws_acm_pca_provider`** — `certificate_provider` backed by AWS
  Certificate Manager Private CA; unit/LocalStack/real-AWS test tiers
- [x] **TLS hot-reload** — `reload_tls_material()`/`enable_auto_reload()` for
  `cpp_httplib_server`/`client` and `coap_server`/`client`; atomic
  write-tmp-then-rename certificate rotation via
  `temp_cert_files::replace_atomically()`
- [x] **`ca_cluster_node`** — Raft-replicated CA (`ca_state_machine` ledger of
  bootstrap/issuance/revocation, leader reconstructs via `from_existing()`
  and replays the ledger on election); multi-node subprocess test coverage
  including leader failover; packaged for 3-AZ AWS deployment (systemd, ECS
  task definitions); the real-EC2 failover test passed on x64 and arm64
  in Real Cloud Tests run 37510899453 (October 6, 2026), and the LocalStack
  test runs against stock LocalStack in CI
- [x] **ACME support (RFC 8555/8738)** — `acme_test_server` mock CA,
  `acme_certificate_provider` (JWS order lifecycle, http-01/dns-01
  challenges, `"ip"`-typed identifiers, per-identifier challenge-type
  dispatch), `.local` (mDNS) challenge validation with a distinguishable
  `mdnsResolverUnavailable` error when unavailable
- [x] **Fingerprint-pinned bootstrap** — `ca_bootstrap_client::fetch_trusted_root()`
  establishes first-contact TLS trust from an out-of-band SHA-256 root
  fingerprint + bearer token, before any certificate chain exists to verify
  against
- [x] **`ca_cluster_node` RPC mTLS** — secures the Raft-internal RPC channel
  between `ca_cluster_node` peers (previously plain TCP via
  `tcp_rpc_client`/`tcp_rpc_server`, itself untouched) with mutual TLS via
  a new sibling transport (`include/raft/tls_tcp_rpc.hpp`,
  `tls_tcp_rpc_client`/`tls_tcp_rpc_server`); two-phase bootstrap — a
  static, operator-provisioned shared credential (mirroring the existing
  unseal-passphrase distribution) authenticates peers before the CA root
  exists, then each node self-service-acquires its own CA-issued
  certificate and cuts over automatically once a Raft-replicated
  `rpc_tls_ready` readiness set shows every configured peer has done the
  same; spec at `.kiro/specs/ca-cluster-rpc-mtls/`, 13/13 tasks complete;
  4 real concurrency bugs (persistent client `SSL_CTX*`, server-side
  socket timeouts, accept/present trust-widening ordering, follower
  RPC-forwarding gaps) plus a 5th, CI-only deadlock (leader switching
  identity before any follower had time to widen its own trust policy,
  which broke the read-index heartbeats the follower's own widen step
  needed — closed with a 3-second grace period) found and fixed via
  multi-process and real-CI testing, none of which loopback/2-node-
  in-process testing alone caught; real-AWS validation tracked separately
  — see below
- [x] **`ca_cluster_node` RPC mTLS — real-AWS validation** — extends
  `certificate-authority`'s existing real-EC2 harness
  (`tests/ca_cluster_node_real_ec2_test.cpp`, plain-TCP) to run RPC TLS
  across three real, separate EC2 instances via a new sibling fixture
  (`tests/ca_cluster_node_rpc_tls_real_ec2_test.cpp`): bootstrap-and-cutover
  with the bootstrap credential deleted afterward, staggered node join,
  restart without the bootstrap credential, and a network-isolation
  recovery scenario (subnet-level deny-all NACL swap, reusing the same
  proven technique `aws_quorum_manager_real_ec2_test.cpp` already
  implements, rather than the per-instance security-group reassignment
  originally speced but never actually used anywhere in this codebase) —
  the last of which no loopback test can exercise at all. Directly
  motivated by the CI-only deadlock above: loopback/CI-container testing
  already missed one real race once, so this adds a second,
  environment-specific line of defense on real infrastructure. Also
  generalizes `aws-quorum-manager`'s cost-tracking and signal-driven-cleanup
  apparatus (previously only in `tests/aws_quorum_manager_real_ec2_test.cpp`)
  into a shared header (`tests/aws_real_ec2_test_support.hpp`) so every
  real-EC2 test binary gets both — including
  `ca_cluster_node_real_ec2_test.cpp`, which had neither before and would
  have leaked a VPC and running EC2 instances if killed mid-run; fixed an
  unrelated pre-existing bug found along the way in that same file (its
  `--peers`/curl checks used `https://` against a server the test never
  actually configures with `--tls-cert`/`--tls-key`). Spec complete,
  9/9 tasks implemented (`.kiro/specs/ca-cluster-rpc-mtls-real-aws/`); full
  project builds cleanly and every fixture was confirmed to fail gracefully
  with a clear "skip" message when AWS credentials are absent — same
  compile-verified-only limitation `ca_cluster_node_real_ec2_test.cpp`
  already had (no AWS account available in this environment to actually run
  any of the three real-EC2 binaries).
- [x] **`ca_cluster_node` custom AMI (Packer build pipeline)** — produces a
  golden, secret-free AMI with `ca_cluster_node` and its systemd unit
  pre-installed, giving `aws_ec2_quorum_manager_config.image_id` and
  `KYTHIRA_EC2_TEST_AMI` a real, scripted producer instead of a manually
  hand-built AMI; `packer/ca_cluster_node/` (template + `extract-binary.sh`/
  `provision.sh`/`build.sh`), a static-checks CI job, and an on-demand
  `ami-build` CI bundle; spec at `.kiro/specs/ca-cluster-node-ami/`, all 8
  tasks complete. First verified statically (`packer fmt`/`init`/`validate
  -syntax-only`/`shellcheck`); since then the `ami-build` bundle has built
  both architectures' AMIs for real, in Real Cloud Tests run 37510899453
  (October 6, 2026), after PR #465 added the autotools gperf needs and a
  180-minute timeout, and `ca_cluster_node_real_ec2_test` passed on those
  AMIs in the same run

### Cloud Provider Support

**Requirement (applies to every entry below, including AWS):** each cloud
provider's support SHALL ship with at least one example configuration file
(e.g. a `.env.example`, sample YAML/JSON config, or documented CLI-flag
set) and accompanying documentation showing how to configure and run it —
mirroring the existing `docker/ca_cluster_node/ca_cluster_node.env.example`/
`docker/ca_service/ca_service.env.example` convention. **Met for every
provider as of October 4, 2026**: AWS, Azure and GCP now ship
`docker/{aws,azure,gcp}_quorum_manager/` (an `.env.example` documenting
every config-struct field, plus a README covering the prerequisite
resources, IAM and verification), alongside OCI's and Alibaba's. The AWS,
Azure, GCP and OCI files are checked by `scripts/check-cloud-env-examples.py`
in the `docs` CI job, which fails when a config struct gains, loses or
renames a field the example does not follow; that check found the OCI file
already missing `security_token` and still calling Instance Principal
unimplemented, both fixed in the same change.

- [x] **AWS** — `aws_ec2/asg_quorum_manager` (node ID = EC2 instance ID hex,
  `DescribeInstanceStatus` liveness, consistency poll) and
  `aws_acm_pca_provider` (`certificate_provider` backed by AWS Certificate
  Manager Private CA); `aws-sdk-cpp` features: `acm-pca`, `autoscaling`,
  `ec2`, `iam`, `s3`, `sts`. Example config and operator guide:
  `docker/aws_quorum_manager/` (added October 4, 2026).
- [x] **Microsoft Azure** — `azure_vm_quorum_manager` (direct ARM
  `Microsoft.Compute/virtualMachines` PUT/DELETE, tag-scan `next_node_id()`
  since ARM requires the caller to choose the VM name up front,
  `instanceView` power state for liveness) and `azure_vmss_quorum_manager`
  (VMSS `sku.capacity` PATCH, production-grade, rejects
  `upgradePolicy.mode=Automatic` scale sets) and `azure_key_vault_ca_provider`
  (`certificate_provider` backed by Azure Key Vault Keys — CSR
  parsing/TBSCertificate assembly happen locally, only the final signature
  comes from Key Vault's `Sign` operation over the TBSCertificate digest);
  `azure-core-cpp`/`azure-identity-cpp`/`azure-security-keyvault-keys-cpp`.
  Example config and operator guide: `docker/azure_quorum_manager/`
  (added October 4, 2026). The CA provider issues certificates with
  every Key Vault signing algorithm (`rs256`/`rs384`/`rs512`/`ps256` on RSA
  keys, `es256` on P-256, `es384` on P-384), selectable with `ca_service
  --key-vault-signing-algorithm`; until 2026-10-04 only `rs256` worked
  end-to-end. Covered offline by `azure_key_vault_ca_provider_unit_test`;
  the non-RS256 algorithms have not run against a live vault. This spec's own
  real-Azure integration test file
  (`tests/azure_quorum_manager_real_test.cpp`) now implements its design
  doc's full test list (10 VM + 5 VMSS cases) and compiles/skip-paths
  cleanly, but none of it has run against a live Azure subscription yet —
  treat the real assertion logic as unverified until that first run happens.
  **Update, August 4, 2026**: those cases now launch through a spot-first SKU
  escalation ladder (`tests/azure_real_test_support.hpp`), mirroring
  `aws_quorum_manager_real_ec2_test.cpp`'s `spot_first_launch_options()` and
  staying, like it, entirely in the test layer — `azure_vm_quorum_manager` is
  untouched. Live retail prices are joined against `Microsoft.Compute/skus`
  availability, since ranking on price alone puts SKUs this subscription
  cannot purchase at the top of the ladder. Two filters the original design
  didn't anticipate turned out to be load-bearing and were found by probing
  live eastus data rather than by inspection: **CPU architecture** (the
  cheapest SKUs in the region are Ampere/Arm64 and undercut every x64 spot
  price, but cannot boot the suite's x86-64 image) and **Hypervisor
  generation** (every cheap modern family is Gen2-only, so the fixture's
  image moved from `22_04-lts` to `22_04-lts-gen2`; that mismatch is a hard
  `BadRequest`, which escalation deliberately does *not* retry). The image
  change also un-breaks CI's own `AZURE_TEST_VM_SIZE=Standard_D2s_v7`, which
  is likewise Gen2-only and could not have booted the Gen1 image. The
  `Standard_D2s_v5` default that appeared ~10 times in this file is gone; it
  is `NotAvailableForSubscription` here (confirmed against live ARM) and so
  could never have launched. Escalation's own logic — parsing, ranking, the
  capacity/quota-vs-fatal classifier, and the walk — is verified offline and
  deterministically by `tests/azure_spot_escalation_test.cpp` (19 cases), the
  only way to exercise a path that a healthy live run never reaches; the
  live fetch/rank path was separately confirmed against the real
  subscription (42-rung ladder, cheapest spot `Standard_F1als_v7` at
  $0.01118/hr vs $0.0605/hr on-demand).
  **The whole VM suite has now run green against live Azure** — the first
  time any case in this file has executed its real assertion logic, closing
  the "treat as unverified" caveat above for the 8 VM cases (the 2 needing a
  pre-provisioned PPG/Availability Set still skip, and the VMSS suite still
  needs `AZURE_TEST_VMSS_NAME`). Escalation was verified *under the failure
  condition*: with `AZURE_TEST_FORCE_FIRST_VM_SIZE=Standard_D2s_v5` the run
  advanced on a real `SkuNotAvailable` and still provisioned, while the
  control run (variable unset) recorded zero escalations — so the
  precondition is proven to have fired. Total suite cost: $0.036.
  Getting there surfaced **four pre-existing bugs**, each fixed in its own
  commit and none related to escalation: (1) `next_node_id()`'s ARM `$filter`
  used the `tagName`/`tagValue` form, which is valid only on the generic
  `/resources` endpoint — and which ARM rejects *only once the resource group
  contains a VM*, so provisioning worked for a cluster's first node and 400'd
  for every node after, meaning `azure_vm_quorum_manager` could never have
  built a multi-node cluster (this supersedes `870cfc0`'s encoding
  diagnosis: the request 400s identically whether minimally or fully
  percent-encoded); (2) no `osDisk` was sent on create, so ARM defaulted
  `deleteOption` to `Detach` and every VM ever provisioned orphaned a
  permanently-billing managed disk; (3) the fixture set neither
  `ssh_public_key` nor an `adminPassword`, so ARM refused every VM outright;
  (4) `provision_and_assess_single_zone` asserted `healthy` on a 1-node
  topology, which `classify_status()` makes unreachable (`live == majority`
  → `critical`). Two ladder refinements also came out of the live run: a
  `LowPriorityCores` refusal now jumps straight to the on-demand rung
  (region-wide spot quota dooms every spot rung identically — observed as 40
  consecutive identical refusals), and confidential-compute SKUs are excluded
  since they reject any create lacking `securityProfile.securityType` with a
  fatal `BadRequest` that aborts the walk.
  Two further fixes closed the loop. `provision_timeout_cleanup` leaked the
  VM it deliberately times out on, every run: the manager *does* call
  `best_effort_delete_vm` on that path, but with a 1-second timeout the VM is
  still mid-create, ARM refuses to delete a resource with an operation in
  flight, and the failure is logged and swallowed by design — so the NIC
  delete then failed too, the NIC still being attached. Fixed in
  `AzureIntegrationFixture::teardown()` rather than in the manager, since the
  manager's delete is necessarily racing an ARM operation it does not control
  while the fixture runs after the test body, when the create has settled;
  the sweep matches the fixture's own `kythira:cluster` tag (unique per test
  case), retries past 409s, and logs every VM it deletes so a future leak
  stays visible instead of being silently absorbed. Because `teardown()` is
  also what the signal handler calls, an interrupted run now cleans up too,
  which it never did before.
  Separately, `external_arm_post_action` treated ARM's `202 Accepted` as
  completion. Deallocation is asynchronous, so callers got back a
  still-running VM and then immediately asserted on `assess_quorum`'s live
  count — racing ARM rather than testing the manager, and *usually winning*,
  which is worse than always losing: two consecutive full-suite runs with no
  code change between them came out green and then failed with `1 != 0` and
  `6 != 5`. It now polls instanceView until the VM leaves
  `PowerState/running`. The earlier green run recorded above was therefore
  weaker evidence than it looked; the suite has since been confirmed green on
  two consecutive full runs, each ending with the resource group holding
  nothing but the permanent VNet/NSG/Key Vault.
- [x] **Google Cloud Platform (GCP)** — `gcp_compute_quorum_manager` (direct
  GCE `instances.insert`/`list`/`delete`, node ID = GCE instance ID,
  `instances.get` status for liveness) and `gcp_mig_quorum_manager` (Managed
  Instance Group, production-grade) and `gcp_privateca_certificate_provider`
  (`certificate_provider` backed by Certificate Authority Service);
  `google-cloud-cpp` with the `compute` and `privateca` components, gated
  behind the independent `KYTHIRA_HAS_GCP_SDK`/`KYTHIRA_HAS_GCP_PRIVATECA`.
  Spec at `.kiro/specs/gcp-cloud-services/`, 13/13. **Verified against live
  GCP**, not just compile-verified: `gcp_quorum_manager_real_gce_test` passes
  11/11 and `gcp_privateca_provider_real_test` passes while provisioning and
  tearing down its own CA pool, using Workload Identity Federation
  credentials provisioned by `scripts/ci-cloud-credentials/gcp/`, with a
  post-run audit confirming no leaked instances, disks, MIGs, or CA pools.
  That first live run is what surfaced three real defects (a bare network
  short name rejected by `instances.insert`, the CAS suite silently skipping
  while CTest reported the skip as a pass, and `provision_timeout_cleanup`
  never timing out while leaking its instance). Example config and operator
  guide: `docker/gcp_quorum_manager/` (added October 4, 2026).
- [x] **Oracle Cloud Infrastructure (OCI)** — `oci_instance_pool_quorum_manager`
  (Instance Pool `size` for provisioning, `DetachInstancePoolInstance` for
  decommission, tag-scan `next_node_id()` since an OCID's trailing segment is
  not hex-decodable, `lifecycleState` + a `kythira-last-heartbeat` freeform
  tag for liveness) and `oci_certificates_provider` (`certificate_provider`
  backed by OCI Certificates Management, `configType =
  MANAGED_EXTERNALLY_ISSUED_BY_INTERNAL_CA` so the caller's CSR is submitted
  and the private key never reaches OCI). Spec at
  `.kiro/specs/oci-cloud-provider/`, all of Tasks 0-7 complete (Task 6, the
  last, closed August 12, 2026 with a green `oci` CI job).
  **No new dependency**: Oracle publishes no C++ SDK, so both components
  speak the OCI REST API directly over httplib/boost::json/OpenSSL with
  hand-rolled Request Signing v1 (`oci_signing.hpp`), gated behind the
  independent `CONFIG_OCI_QUORUM_MANAGER`/`CONFIG_OCI_CERTIFICATES_PROVIDER`
  kconfig flags rather than SDK detection — `vcpkg.json` is unchanged.
  **This is the first provider to ship the example config file this section
  requires** (`docker/oci_quorum_manager/`); AWS, Azure and GCP followed on
  October 4, 2026.
  **Ticked August 12, 2026 — every task (0–7) complete, including Task 6's
  real-OCI tier and CI wiring.** The mock tier's 31 cases were later joined
  by live verification of both providers against a real tenancy, and
  finally by the evidence the tick was held for: **a green `oci` CI job
  (run 31564877239) under keyless Workload Identity Federation** — GitHub
  OIDC → UPST exchange → provision/assess/decommission of a live instance
  ($0.000605 reported) and root-fetch/CSR-issuance/revoke, then a leak
  audit. The prediction that the first live runs would surface defects no
  mock could see held every time: four defects on the first live campaign
  (spike-notes Findings 5–8), and five more on the CI bring-up's twelve
  dispatches (Finding 20 — among them OCI's August 2026 authorization-path
  migration, which makes the instance pool itself a resource principal
  needing its own Dynamic Group). Instance Principal auth (Requirement 1.6)
  is implemented (`oci_federation.hpp`), verified against the go-sdk
  contract and a cryptographic mock tier; its one remaining caveat is that
  no code path has yet run *on* an OCI instance.
  **Requirement 4.4's node-side half now exists in code**:
  `oci_heartbeat_writer` (`include/raft/oci_heartbeat_writer.hpp`) stamps
  `kythira-last-heartbeat` via the Requirement 4.2 read-merge-write cycle,
  discovers its own OCID from the metadata service, and is mock-verified
  (`oci_heartbeat_writer_unit_test`, ports 18325/18326). Running it under
  real Instance Principal on a pool instance — which would also close the
  caveat above — was blocked on tenancy prerequisites, all verified absent
  on August 12, 2026 (empty route table, OL9 pool image incompatible with a
  CI-built binary's glibc, no artifact channel, no instance-principal
  DG/policy). **Later the same day, all but the image switch were
  provisioned live** with the user driving the permission grants: service
  gateway `kythira-ci-sgw` + the route table's first rule (subnet stays
  private, OCI services reachable), bucket `kythira-ci-artifacts` + policy
  for the CI group (`manage object-family` — PAR creation needs the manage
  verb), and dynamic group `kythira-ci-instance-dg` + policy
  `kythira-ci-instance-hb` (`read`+`use instances`; the planned self-only
  narrowing was attempted after the on-instance verification and **backed
  out the same hour** — the `where request.principal.id =
  target.instance.id` clause broke the CI group's bucket upload
  cross-principal while compute calls kept working; the broad grant is
  now deliberate and permanent-until-Oracle-fixes-it, with the evidence
  and a re-attempt checklist in `policies/heartbeat.txt`). **Same day, later: DONE end to end — the caveat is
  closed.** The pool launches Ubuntu 24.04 with the static cloud-init
  (`kythira-ci-config-ubuntu24-heartbeat-v3`), the oci CI job builds and
  publishes the writer behind a PAR, and the real suite's provision case
  writes the artifact-url tag, observes `kythira-last-heartbeat` appear,
  and — for the first time under a non-zero `heartbeat_timeout` — has
  `assess_quorum` classify the node live off a real on-instance heartbeat
  written under Instance Principal. Verified by a green local suite run
  against the live tenancy ($0.001226) and a green CI dispatch. Getting
  there took five instrumented instance boots and found two defects
  invisible from the mock tier: the clang CI binary's **dynamic libatomic**
  does not exist on Canonical cloud images (fixed: static archive-first
  link + `--as-needed`, `cmd/oci_heartbeat_writer/CMakeLists.txt`), and
  **cloud-init 26.1 silently drops a bare non-ASCII user-data shellscript**
  (valid UTF-8, correct `#!`, classified fine by the same version's
  `UserDataProcessor` in isolation) while MIME-wrapped or pure-ASCII
  content runs — the cloud-init script is now ASCII-only by hard rule, and
  every bootstrap milestone is mirrored to the serial console, the only
  external read on a private no-SSH subnet. The six debug instance
  configurations this note once listed are gone (checked October 23, 2026);
  `kythira-ci-config-ubuntu24-heartbeat-v3` and `kythira-node-config` are
  the live ones and stay.
- [x] **Alibaba Cloud** — `alibaba_ess_quorum_manager` (ESS scaling-group
  capacity + ECS tags, `aws_asg_quorum_manager` semantics) and
  `alibaba_oss_persistence_engine` (one object per state item, synchronous
  durable writes) — spec `.kiro/specs/alibaba-cloud-services/`, operator docs
  `docker/alibaba_quorum_manager/README.md`. Both hand-roll their signing
  (ACS3-HMAC-SHA256 / OSS V4) following the OCI no-SDK shape; no vcpkg or
  find_package change. Test tiers per the spec: unit (golden vectors from the
  vendor's own worked example), a **signature-verifying** mock server, and an
  opt-in real tier (exit-77 skip, never CTest-registered) wired into
  `real-cloud-tests.yml` behind `REAL_CLOUD_TESTS_ALIBABA_*`, using the
  vendor's official OIDC action.
  **Verification status, honestly:** the OSS persistence engine is **verified
  against the live service** (August 14, 2026 — all four real cases, incl. a
  fresh engine reading back another's writes; ~2-3 s per object round trip to
  `ap-southeast-1`, recorded because it puts WAN latency on the election hot
  path). The ESS quorum manager is **partially verified live** (same day,
  spike-notes.md Finding 9): its read path — `DescribeScalingGroups`,
  `DescribeScalingInstances`, the tag scan, idempotent decommission of an
  absent node — passes against the real API. Its write path is **half-confirmed**
  (Finding 10): `ModifyScalingGroup` capacity+1 is the correct trigger and
  succeeded live, and the beyond-spec capacity rollback on timeout works. The
  rest — `RemoveInstances`' decrement parameter, the `InService`/`Running`
  spellings, ECS batch-response parsing — still needs an instance to exist,
  and the live attempt was blocked by **`Forbidden.RiskControl`**, an
  account-wide ECS-creation block confirmed with a free `RunInstances`
  dry-run. That is an Alibaba support matter, not a code or config change;
  re-run the single billable case once it clears.
  **Since verified (October 2, 2026):** the write path passed live on August
  17 (spike-notes Finding 10) and in CI on the scheduled run of September 28
  (Finding 13), with the leak audit reading zero capacity afterwards. The
  spec is closed.
  **The certificate provider this entry originally named was descoped** on
  cost grounds (no Alibaba CA will be purchased); revivable — see the spec's
  Requirement 12.

- [x] **Cloud key-object persistence engines** — one
  `kythira::persistence_engine` (`include/raft/persistence.hpp`) per
  implemented cloud provider, backed by that provider's key-object store:
  AWS S3, Azure Blob Storage, GCP Cloud Storage, OCI Object Storage (whose
  bucket plumbing, `kythira-ci-artifacts`, already exists from the
  Requirement 4.4 heartbeat work), and the Alibaba OSS engine that already
  ships.
  **Done, August 19, 2026.** Spec:
  `.kiro/specs/cloud-object-persistence/` — 19 requirements, 20 tasks, tasks
  0-18 closed. Operator documentation: `doc/cloud_object_persistence.md`.

  **Verification status: all five engines are live-verified against their
  real services**, running the same five checks from one shared file
  (`tests/object_persistence_real_cases.hpp`) so that "S3 passes" and "GCS
  passes" are the same claim rather than five copies that drift.
  Conditional writes, checksums, list-after-write, the fencing race,
  backup/verify/restore and latency all passed live on S3 (`us-east-1`),
  GCS (`us-central1`), Azure Blob (`eastus`, ZRS), OCI (`us-phoenix-1`) and
  Alibaba OSS (`ap-southeast-1`). **What is NOT verified, on any provider,
  is durability-on-response** — proving "a 2xx means durable" requires
  killing the service — so every N1 cell in the documentation is
  documentation, and OCI's is documentation that *does not exist*: Oracle
  publishes no "durable before returning success" wording at all, searched
  and not found.

  **The tier paid for itself immediately.** It found two shipped OCI defects,
  either of which alone made OCI object persistence non-functional against
  the real service, and both invisible to 51 passing OCI unit cases: a wrong
  endpoint suffix (invisible because every unit case sets
  `endpoint_override`, which replaces the host outright) and a `/`
  percent-encoded in a query value, which made **every** `list_keys` call
  401. The generalisation is the durable lesson: a signature-verifying mock
  checks the signature against the bytes that *arrived*, so client and mock
  encode identically and always agree, however wrongly they both encode. A
  signature bug of that shape is only observable against a party that signs
  independently.

  **Spec task 19 is DONE** (closed August 23, 2026): all five providers'
  `object-persistence` bundles have passed in dispatched CI runs under their
  least-privilege grants, OCI last at 3/3 (the spec's `tasks.md` Finding 27).
  This paragraph used to say the variables were unset and no run had
  exercised a bundle. The p99s were transcribed on August 21, 2026 (run
  32432380565), and `doc/cloud_object_persistence.md`'s election-timeout
  sizing table is worked from them; at 8 and 20 samples a "p99" is the
  slowest observed request, so the floors are worst-of-run, not tail
  estimates.

  **What the spec decided**, since these were the open questions:
  - **One engine, five stores.** The Raft-correctness body — layout,
    20-digit padding, the in-memory mirror, mirror-after-acknowledgement
    ordering, parse-or-throw load, retry, retention, fencing — is written
    once as `object_store_persistence_engine<Store>` over a new
    `kythira::key_object_store` concept, and each provider contributes only
    a client. This is a **deliberate departure** from the independent-sibling
    shape of the quorum managers and certificate providers, on the grounds
    that compute-fleet APIs differ semantically while object stores do not.
    `alibaba_oss_persistence_engine` becomes an instantiation and keeps its
    name, its constructor and its tests.
  - **The synchronous-flush requirement is confronted, not softened.** No
    batching, no write-behind, no relaxed-durability mode. One election
    round costs four sequential durable writes, so
    `election_timeout_min ≥ 4 × p99(PUT) + rpc_rtt`, and sustained append
    throughput is bounded by one PUT round trip per entry per node. The only
    measurement the spec started with was **~2-3 s per round trip** to
    `ap-southeast-1` from a developer machine (spike-notes Finding 7) — a
    geography-dominated upper bound the spec forbids quoting as a production
    number. **In-region figures now exist** (spike-notes Finding 20): p50
    128 ms on S3 `us-east-1`, 145 ms on GCS `us-central1`, ~350 ms on OCI and
    Azure Blob. Alibaba's ~1.6 s remains a **distance** measurement, not a
    provider one, and is still not quotable as either.
  - **Per-provider consistency and conditional-write tables**, with an
    explicit confirmed-vs-OPEN column. S3 and GCS document strong
    read-after-write *and* list-after-write explicitly; list-after-write was
    OPEN for Azure, OCI and OSS and is **now closed empirically on all
    five** — 25 objects under a fresh prefix, LIST immediately, three rounds,
    complete every round. For Azure and OCI the run *is* the evidence, since
    neither vendor publishes a listing-specific statement, and the tables say
    so rather than borrowing S3's wording. Azure's durability-on-response
    depends on the account's redundancy mode (ZRS is the only one documented
    as synchronous to all replicas), which is account configuration the
    engine does not read and cannot enforce.
  - **Fencing**: compare-and-swap on `term`/`voted_for` — the safety
    chokepoint a second writer cannot avoid — plus create-only preconditions
    on log appends, which cost nothing and catch the one corruption path the
    chokepoint misses (a stale leader appends without ever changing its
    term). Zero extra round trips, terminal latch, and snapshot/DELETE left
    unconditional as a **stated residual**. It **detects**; it does not
    coordinate. Azure
    Blob leases were considered and rejected. Where a provider cannot
    express the precondition it is a **compile error**, never a silent
    degradation — and **Alibaba OSS is that provider, confirmed live**:
    `If-Match` on PutObject is `400 NotImplemented` for a *current* ETag as
    well as a stale one, so there is no ETag-predicated write to fence on.
    `alibaba_oss_client` satisfies `key_object_store` and not
    `conditional_key_object_store`, and the fenced engine over it does not
    compile. A live run also corrected the spec's own understanding of what
    the fence buys: `compare_and_swap` **detects** a second writer and does
    not arbitrate — after a takeover the *stale* writer keeps succeeding and
    the *new owner* is refused, until the winner writes that same object.
  - **Backup and restore are in scope**, as `object_store_backup` plus a
    `cmd/raft_object_backup` CLI, with two deliberately separate restore
    verbs — clone (same identity) and seed (new cluster from a snapshot,
    membership replaced). Snapshot retention is added but documented as
    **not** a backup: it shares a bucket, prefix, credential and blast
    radius with what it would recover from.
  - **Named as future work, deliberately out of scope**: a batched
    `append_log_entries` and a `save_hard_state(term, vote)` on the
    `persistence_engine` concept. Both would lift real limits this spec
    accepts, and both are concept changes affecting every engine —
    `file_persistence_engine` and `memory_persistence_engine` included —
    rather than cloud concerns.
    **Landed October 4, 2026** as optional extensions
    (`.kiro/specs/batched-durable-writes/`): a follower's AppendEntries run is
    one `append_log_entries` call, sent with up to `append_concurrency` PUTs in
    flight on the object store, and `save_hard_state` writes term before vote
    and skips unchanged slots. It also fixed a vote-before-term write order on
    the grant path that could produce a double vote after a crash. Still open:
    one request per entry, and term and vote as two ordered PUTs.
    **Both closed October 21, 2026, as opt-in layouts**
    (`.kiro/specs/object-store-batched-layout/` tasks 1-9):
    `log_layout::segmented` and `hard_state_layout::combined`. The design's
    residual gaps, copied:
    1. **The cluster's append ceiling is unchanged** (leader, one PUT per
       command under `_mutex`). Leader group commit is
       `.kiro/specs/object-store-group-commit/`.
    2. **Segmented-layout fencing detects less**: a stale appender writing
       only inside the owner's segments is discarded at load, not detected.
    3. **DELETEs and snapshot writes stay unconditional** (unchanged).
    4. **The lost-response latch** now also covers truncation's `If-Match`
       overwrite.
    5. **A lagging listing that hides `<prefix>/term`** reads term 0 on any
       binary, as today; list-after-write is empirically closed on all five
       providers but not documented by Azure or OCI.
    6. **Window between m1 and m2** under fencing, bounded by
       construction-time completion.
    7. **No in-place downgrade**; the remedy is the optional offline
       `relayout` (task 11).
    8. **An older backup tool** produces a backup it then rejects from a
       bucket with segments and a legacy `term`.
    9. **On the legacy layout after task 1**, a crash inside the grant's two
       PUTs stores the previous term's vote beside the new term — liveness
       only.
    10. ~~**Segment-sized PUT latency is unmeasured**~~ Measured October 22,
        2026 (task 10): at most 721 ms p99 in-region for a ~0.88 MiB segment,
        so the 1 MiB default stands.
  **The Alibaba requirement was already discharged**: the mandate that
  whichever spec introduces Alibaba Cloud support SHALL include an Alibaba
  OSS key-object persistence engine in scope was met by
  `.kiro/specs/alibaba-cloud-services/` (Requirements 14–15), whose engine
  kept deliberate single-slot, no-fencing parity with
  `file_persistence_engine` precisely so the four decisions above could be
  made uniformly here.
  **All five engines are implemented and live-verified.** The one thing that
  did *not* land is the emulator/mock tier for S3, Azure Blob and GCS, and
  each of the three was refused for a measured reason rather than skipped:
  LocalStack's community S3 image was discontinued March 2026 and the
  replacement is licensed; Azurite authenticates with SharedKey and
  `azure_blob_client` is AAD-bearer-only by a recorded decision;
  `fake-gcs-server` returns **200 and deletes the object** for a stale
  `ifGenerationMatch` on DELETE, so a fenced suite would go green while the
  emulator destroyed objects a real bucket would have refused. The rule that
  decided all three: **a tier that requires loosening production safety to go
  green is not paying for itself, and one that produces false greens is worse
  than not existing.**

### RPC Serializer Implementations

`kythira::rpc_serializer` (`include/raft/types.hpp`) is a compile-time
concept — `serializer_type` is a template parameter on `raft_types`/
`tcp_raft_types` (default `json_rpc_serializer`,
`include/raft/json_serializer.hpp`), so adding a concrete alternative needs
no change to that seam, only a new type satisfying the concept plus
`serialize`/`deserialize` overloads for every RPC message type (RequestVote,
RequestPreVote, AppendEntries, InstallSnapshot, ClusterJoin, and their
responses — see `tests/rpc_serializer_concept_test.cpp` for the exact
surface a conforming implementation must cover).

- [x] **Protocol Buffers** — `.proto`-defined messages for the existing RPC
  request/response types, compiled via `protoc`; a schema-driven alternative
  to today's hand-rolled `boost::json` construction, with generated
  accessors instead of manual field-by-field (de)serialization. Implemented
  as `protobuf_rpc_serializer<Data>` (`include/raft/protobuf_serializer.hpp`);
  spec at `.kiro/specs/protobuf-rpc-serializer/`, 44/44. Five test binaries
  (`protobuf_rpc_serializer_concept_test`, `..._serialization_property_test`,
  `..._malformed_message_property_test`, `protobuf_rpc_integration_test`,
  `protobuf_json_benchmark_test`) run in CI; wire-size/throughput numbers in
  `doc/protobuf_serializer_performance_comparison.md`. Deliberately
  independent of the gRPC transport below — distinct `.proto` packages, no
  gRPC dependency
- [x] **gRPC / protobuf-binary** — layers gRPC's binary wire format (protobuf
  payloads over HTTP/2) on top of the Protocol Buffers message definitions
  above; needs its own `network_client_type`/`network_server_type`
  transport pairing (gRPC owns framing/HTTP/2 itself, unlike the
  serializer-only JSON path used over `tcp_rpc`/`tls_tcp_rpc`), not just a
  new `serializer_type`. Implemented as `grpc_client`/`grpc_server`
  (`include/raft/grpc_transport{,_impl}.hpp`, `src/grpc_transport_impl.cpp`)
  over `proto/raft.proto`, with TLS/mTLS, the callback API, metrics and the
  optional network-concept extensions; `GRPC_TRANSPORT` Kconfig symbol,
  gracefully degrading when gRPC/Protobuf are absent. Spec at
  `.kiro/specs/grpc-transport/`, 13/13. Task 13's last items (the
  strict-mode/graceful-degradation configure checks and the performance
  sanity pass) closed August 10-12, 2026; see the `grpc-transport` note under
  "Partially Implemented" above. The transport and its three test binaries
  are CI-verified. Docs in
  `doc/grpc_transport_README.md`
- [x] **CBOR (RFC 8949)** — compact binary JSON-equivalent encoding; same
  logical structure as `json_rpc_serializer`'s `boost::json::object` field
  layout, smaller wire size and no text-parsing overhead, likely the
  lowest-effort binary alternative to implement first. Implemented as
  `cbor_rpc_serializer<Data>` / `cbor_serializer` (`raft/cbor_serializer.hpp`):
  hand-rolled RFC 8949 codec (definite-length uint/byte-string/text-string/
  array/map/bool subset), byte fields carried as CBOR byte strings (no base64),
  absent optionals omitted, `name()` → `"cbor"` for CoAP `application/cbor`;
  no `vcpkg.json`/`Kconfig` change
- [x] **Amazon Ion** — Amazon's self-describing binary/text data format
  (binary encoding for wire efficiency, with the text encoding available for
  debugging/logging the same messages). Implemented as
  `ion_rpc_serializer<Data>` (`include/raft/ion_serializer.hpp`) over an
  `ion-c` vcpkg overlay port (`vcpkg-overlays/ion-c`), behind the **opt-in**
  `ion` vcpkg feature and `ION_SERIALIZER` Kconfig symbol; binary and text
  encodings with encoding-agnostic deserialize, `application/ion` CoAP
  Content-Format (65000) and HTTP `Content-Type`. Spec at
  `.kiro/specs/ion-rpc-serializer/`, 45/45. All 6 `ion_*` CTest binaries pass
  against the **real** `ion-c` library — a first, which surfaced four genuine
  bugs, three of them upstream in `ion-c` itself (notably its `ASSERT()`
  macro spinning forever under `-DNDEBUG` on malformed input, fixed by an
  overlay patch). Because the `ion` feature is opt-in, these binaries are
  **not** part of the default CI build's 432 (see "Current Status") — enabling
  them needs `vcpkg install --x-feature=ion`. They are no longer CI-invisible,
  though: ci.yml's `ion-serializer-build` job installs that feature (under
  `gcc-14`, so ion-c's GCC 14 overlay patch is enforced rather than merely
  hoped for) and runs them plus
  `tests/ion_binary_decimal_regression_test.cpp` as a separate check, the
  same way `gcp-sdk-build` covers the `gcp` feature. Its count is deliberately
  kept out of the 432 — a different image, a different defconfig, a different
  compiler

### Metrics Backends

Most entries below are `kythira::metrics`-concept implementations
(`include/raft/metrics.hpp`). This used to say the concept was "today only
satisfied by `noop_metrics`, a zero-cost stub"; the entries below have since
shipped Prometheus, VictoriaMetrics, NetData, Telegraf and OTLP backends
(corrected October 6, 2026). `metrics_type` is a compile-time template parameter on
`raft_types`/`tcp_raft_types` (default `noop_metrics`), so adding a concrete
backend needs no change to that seam, only a new type satisfying the
concept (`set_metric_name`/`add_dimension`/`add_one`/`add_count`/
`add_duration`/`add_value`/`emit`, all non-blocking — I/O deferred to a
background emitter).

**Cloud-vendor monitoring services (AWS CloudWatch, Azure Monitor, GCP
Cloud Monitoring, OCI Monitoring, Alibaba Cloud CloudMonitor) are
intentionally out of scope for a bespoke `kythira::metrics` implementation
each.** The intention for these five is to provide example monitoring
*configuration* — e.g. an OpenTelemetry Collector exporter config for that
vendor, or the vendor's own native agent config — routing whatever
telemetry Kythira already emits through a shared exporter to that vendor's
ingestion API, plus documentation, rather than a full custom SDK-based
`kythira::metrics` type per vendor. Writing and maintaining five separate
vendor-SDK integrations inside Kythira itself would duplicate integration
work already done well by an OpenTelemetry Collector (or the vendor's own
agent), and would tie Kythira's own dependency footprint to every vendor
SDK it wants to support. The self-hosted agents below (Prometheus,
Telegraf, VictoriaMetrics, NetData) remain full `kythira::metrics`
implementations — they have no equivalent "someone else already wrote the
integration" story, so Kythira has to speak their wire protocol directly.

**Requirement (applies to every entry below):** each metrics/logging agent
integration SHALL ship with at least one example configuration file (e.g.
an agent config snippet, scrape config, or `.env.example`) and accompanying
documentation showing how to point it at a real backend — same convention
as the Cloud Provider Support requirement above.

**Testing requirement (applies to every entry below):**

- A test that sends real data to a **self-provisioned** instance of that
  agent/aggregator via Docker (a real Prometheus/OTel Collector/Telegraf+
  backend/NetData container, or a local emulator such as LocalStack for a
  vendor API that has one, mirroring the existing
  `aws_quorum_manager_localstack_test.cpp` pattern) SHALL be added, mirroring
  the existing `docker_chaos` scenario-test convention (e.g.
  `docker-dns-sd-discovery-tests`, `docker-poco-discovery-tests`) and
  following `CLAUDE.md`'s container-runtime-compatibility rules. This test
  SHALL be **enabled by default** — it runs in every environment with a
  container runtime available, the same as every other `docker_chaos`
  scenario test, including on GitHub-hosted CI runners (which are
  themselves cloud-hosted infrastructure, but that is incidental — this
  requirement does not itself call for provisioning any separate, billable
  cloud resource). For a cloud-vendor entry with no self-hostable emulator
  for its specific monitoring API, this tier MAY instead validate just the
  example config's syntax/schema (e.g. `otelcol validate` or equivalent)
  rather than a full data round-trip, since there is nothing to emulate
  the vendor's ingestion endpoint against locally.
- A second test exercising the **actual vendor-managed service** SHALL be
  added, following the existing `.kiro/specs/ci-real-cloud-tests/` toggle
  pattern already used by
  `aws_quorum_manager_real_ec2_test.cpp`/`ca_cluster_node_real_ec2_test.cpp`.
  For the five cloud-vendor monitoring entries (config-only per the
  section-level note above), this test stands up the routing mechanism
  described by the example config — e.g. a real OpenTelemetry Collector
  configured per that example, or the vendor's own agent configured per
  it — against the real service, and confirms a known metric arrives; it
  is not a direct SDK call from Kythira's own code, since none exists for
  these five. Self-hosted-only agents (Prometheus/Telegraf/NetData) have no
  vendor-managed counterpart and so need only the Docker-based test above.
  This test SHALL be **disabled by default** — real credentials and real
  cost are required, so it only runs when explicitly opted into, exactly
  like every other real-cloud test in this project.

- [x] **OTLP (OpenTelemetry Protocol)** — `otlp_metrics`
  (`include/raft/otlp_metrics.hpp`) and `otlp_logger`
  (`include/raft/otlp_logger.hpp`), covering both metrics and logging (this
  section's Requirement/Testing-requirement language above applies to
  logging integrations too, not metrics alone); OTLP/HTTP JSON only, no
  gRPC/protobuf-binary; shared non-blocking batching exporter
  (`include/raft/otlp_exporter.hpp`); wired into `chaos_node` as opt-in via
  `OTLP_ENDPOINT`; spec at `.kiro/specs/otlp-telemetry-backend/`. Because
  OTLP is vendor-neutral, a suitably configured OpenTelemetry Collector
  reaches many of the vendor-specific backends still listed below
  (CloudWatch, Prometheus, etc.) indirectly — those entries are not
  themselves considered done by this one; they remain useful as direct,
  Collector-free integrations.
  **Correction, August 13, 2026 (found while verifying the four self-hosted
  backends below): this entry's Docker scenario test had never verifiably
  passed on the arm64 smoke workflow.** Its workflow step was
  `continue-on-error: true` — reporting green while the node container died
  at the entrypoint (`otlp-collector-compose.yml` lacked the `NET_ADMIN`
  the iptables setup needs) and while the test's read-back ran
  `docker exec … cat` against a distroless collector image with no `cat`
  in it. All three fixed (capability granted, read-back via `docker cp`,
  step unmasked); run 31653717200 is this scenario's first verifiable pass.
  The unit tiers were never affected.
- [x] **AWS CloudWatch** — example OpenTelemetry Collector config
  (`docker/cloud-monitoring/cloudwatch-collector-config.yaml`): `awsemf`
  (metrics as EMF documents into CloudWatch Logs, extracted server-side
  into the `Kythira/ChaosNode` namespace) + `awscloudwatchlogs` (logs);
  docs `doc/cloud_vendor_monitoring.md`; natural pairing with
  `aws_ec2_quorum_manager`/`aws_asg_quorum_manager`. Docker tier: the one
  vendor entry with a self-hostable emulator of its ingestion API
  (LocalStack, mirroring `aws_quorum_manager_localstack_test.cpp`), so a
  full round-trip — chaos_node → Collector running the unmodified example
  config → LocalStack, read back through the CloudWatch Logs API
  (`docker-cloudwatch-metrics-tests`,
  `tests/docker_chaos/cloudwatch_metrics_scenario_test.cpp`). Real-cloud
  tier: `aws-monitoring` job (`scripts/real-cloud-monitoring/aws-cloudwatch.sh`),
  disabled by default behind `REAL_CLOUD_TESTS_AWS_MONITORING_ENABLED`;
  CI-role bundle `cloudwatch-monitoring` (provisioned August 13, 2026).
  **Verified against the real service** the same day (dispatch run
  31711151464): probe metric extracted into `Kythira/ChaosNode` by real
  CloudWatch 9 s after ingestion, log record confirmed at 10 s.
- [x] **Azure Monitor** — example OpenTelemetry Collector config
  (`docker/cloud-monitoring/azure-monitor-collector-config.yaml`):
  `azuremonitor` exporter, metrics + logs into an Application Insights
  resource; docs `doc/cloud_vendor_monitoring.md`. Docker tier: no
  self-hostable emulator of the ingestion API exists, so the config is
  validated with the Collector's own `validate`
  (`docker-cloud-monitoring-config-tests`). Real-cloud tier:
  `azure-monitoring` job, disabled by default behind
  `REAL_CLOUD_TESTS_AZURE_MONITORING_ENABLED` (needs the two
  monitoring-specific values in `scripts/ci-cloud-credentials/azure/README.md`).
- [x] **GCP Cloud Monitoring** — example OpenTelemetry Collector config
  (`docker/cloud-monitoring/gcp-cloud-monitoring-collector-config.yaml`):
  `googlecloud` exporter, metrics via `timeSeries.create`
  (`workload.googleapis.com/*`) + logs via Cloud Logging; docs
  `doc/cloud_vendor_monitoring.md`. Docker tier: Collector `validate`
  (no emulator of the ingestion API). Real-cloud tier: `gcp-monitoring`
  job, disabled by default behind `REAL_CLOUD_TESTS_GCP_MONITORING_ENABLED`
  (three extra roles for the CI service account —
  `scripts/ci-cloud-credentials/gcp/README.md`).
- [x] **OCI Monitoring** — example config for the vendor's own agent
  (`docker/cloud-monitoring/oci-management-agent-prometheus-emitter.properties`):
  opentelemetry-collector-contrib has no OCI Monitoring exporter (checked
  at v0.116), so the Management Agent's PrometheusEmitter scrapes the
  node's existing Prometheus endpoint (`PROMETHEUS_METRICS_PORT`) and
  posts via `PostMetricData` under namespace `kythira_chaos_node`; docs
  `doc/cloud_vendor_monitoring.md` (OCI-side logging documented
  out-of-scope, same reasoning as the NetData logging leg). Docker tier:
  required-key validation of the `.properties` (no vendor validator or
  emulator exists). Real-cloud tier: `oci-monitoring` job — full
  agent-in-container install + query-back, wired and fail-closed behind
  `REAL_CLOUD_TESTS_OCI_MONITORING_ENABLED`, but **never yet run live**:
  the installer URL/install key are unprovisioned
  (`scripts/ci-cloud-credentials/oci/README.md`, Monitoring).
- [x] **Alibaba Cloud CloudMonitor** — example OpenTelemetry Collector
  config (`docker/cloud-monitoring/alibaba-cloudmonitor-collector-config.yaml`):
  `prometheusremotewrite` into a CloudMonitor 2.0 Prometheus instance —
  the entry's original target, CloudMonitor's custom-metrics upload API,
  was deprecated by Alibaba in September 2024 in favour of exactly this
  Prometheus-compatible ingestion, so the config targets the successor
  API; docs `doc/cloud_vendor_monitoring.md` (logs documented
  out-of-scope: CloudMonitor does not ingest logs; SLS is the vendor's
  log product). Docker tier: Collector `validate`. Real-cloud tier:
  `alibaba-monitoring` job, wired and fail-closed behind
  `REAL_CLOUD_TESTS_ALIBABA_MONITORING_ENABLED`, but **no live run is
  recorded yet**. The account and its Managed Prometheus instance
  (`kythira-ci-cms`, remote-write, pay per ingested GB) were provisioned
  August 20, 2026, so the blocker is setting the repository secrets and
  variables and dispatching the job, not a missing account
  (`scripts/ci-cloud-credentials/alibaba/README.md`).
- [x] **Prometheus** — `prometheus_metrics` + `prometheus_scrape_server`
  (`include/raft/prometheus_metrics.hpp`): shared-registry aggregation
  (copyable handle, so the HTTP transports' copy-per-emission idiom works —
  the shape `otlp_metrics`' move-only design cannot serve), text exposition
  0.0.4 with `_total` counter suffixing and sorted labels, no I/O at all on
  the recording path. `chaos_node` opt-in via `PROMETHEUS_METRICS_PORT`;
  example scrape config `docker/prometheus/prometheus.yml`; docs
  `doc/prometheus_metrics_backend.md`. Docker tier per this section's
  testing requirement: `docker-prometheus-metrics-tests` asserts through a
  real Prometheus's own query API (August 12, 2026, smoke-workflow run
  31652592215 — all four backends' scenario tests green in one run).
- [x] **Telegraf** — `telegraf_metrics` (`include/raft/telegraf_metrics.hpp`),
  InfluxDB line protocol (chosen over StatsD: dimensions are first-class
  tags) over UDP (default) or TCP via the shared non-blocking
  `metrics_line_exporter` (bounded queue, drop-oldest, no retry — metric
  datagrams are lossy by design, `dropped_line_count()` makes it
  observable). `chaos_node` opt-in via `TELEGRAF_ENDPOINT`/
  `TELEGRAF_PROTOCOL`; example agent config `docker/telegraf/telegraf.conf`;
  docs `doc/telegraf_metrics_backend.md`. Docker tier:
  `docker-telegraf-metrics-tests` asserts against Telegraf's re-serialized
  file output, which unparseable input never reaches (same green run).
  Bring-up finding worth keeping: the official telegraf image's entrypoint
  drops root to the `telegraf` user even when started `user: "0:0"`, so a
  root-owned output volume fails with the agent exiting at startup — the
  file output writes inside the container instead.
- [x] **VictoriaMetrics** — `victoriametrics_metrics`
  (`include/raft/victoriametrics_metrics.hpp`), and this entry's own
  prediction held exactly: it shares the Prometheus backend's registry and
  renderer outright, adding only a push loop POSTing the cumulative text
  exposition to `/api/v1/import/prometheus` (not remote-write
  protobuf+snappy — the import endpoint ingests the same text a scraper
  reads, keeping the wire human-debuggable). A failed push loses
  resolution, not data, so failures are counted, never retried. Identity
  travels as constant `job`/`instance` labels — pushed data has no scrape
  target to inherit them from. `chaos_node` opt-in via
  `VICTORIAMETRICS_ENDPOINT`; docs `doc/victoriametrics_metrics_backend.md`.
  Docker tier: `docker-victoriametrics-metrics-tests` queries the sample
  back out through VM's Prometheus-compatible API, constant labels included
  (same green run).
- [x] **NetData** — `netdata_metrics` (`include/raft/netdata_metrics.hpp`),
  StatsD over UDP with DataDog-style `|#` tags (accepted by NetData,
  surfaced as chart labels — NOT per-dimension series; the header and
  `doc/netdata_metrics_backend.md` carry that caveat honestly, and
  `include_tags = false` strips them). Same shared `metrics_line_exporter`
  as Telegraf. `chaos_node` opt-in via `NETDATA_STATSD_ENDPOINT`; example
  config `docker/netdata/netdata.conf`. Docker tier:
  `docker-netdata-metrics-tests` reads the chart back through NetData's own
  REST API (same green run). Bring-up finding: NetData's statsd listener
  binds localhost by default — unreachable from a sibling container, and
  the failure mode is a perfectly healthy NetData receiving nothing; the
  example config's `bind to = udp:* tcp:*` is load-bearing.
- [x] **Logging alongside each metrics backend** — closed August 13, 2026,
  per-ecosystem as this item prescribed (the section's preamble claims its
  requirements apply to logging too; before this, only OTLP delivered on
  that). Three real `kythira::diagnostic_logger` implementations, each
  pairing with its metrics backend and enforced as a PAIR at chaos_node
  startup (an unpaired logger env var is rejected with a message naming
  the missing metrics variable, rather than silently running half a
  stack):
  - **Loki** (`include/raft/loki_logger.hpp`, `LOKI_ENDPOINT`, pairs with
    Prometheus): push to `/loki/api/v1/push`, reusing
    `otlp_http_batch_exporter` wholesale; one stream per severity labelled
    {job, instance, level}; structured pairs render as logfmt in the line
    (`| logfmt`-parseable in every Loki version).
  - **VictoriaLogs** (`victorialogs_logger.hpp`, `VICTORIALOGS_ENDPOINT`,
    pairs with VictoriaMetrics): ND-JSON to `/insert/jsonline` on the
    shared `metrics_line_exporter` with an HTTP sender; structured pairs
    are first-class LogsQL fields. Measured, not assumed: `_time` is
    RFC3339-with-nanos because a real VictoriaLogs v1.0.0 REJECTS bare
    nanosecond integers ("too big timestamp in milliseconds" — it parses
    integers as ms), which its own container log said verbatim on the
    first verification dispatch.
  - **Telegraf** (`telegraf_logger.hpp`, `TELEGRAF_LOGS=on`, pairs with
    the Telegraf metrics leg): log events as line-protocol records
    (`kythira_log`, level tag, msg + structured pairs as string fields)
    on the SAME socket_listener — no new listener, port, or agent config;
    the fan-out inheritance argument applied to logs.
  - **NetData: documented pairing only, deliberately** — NetData has no
    app-facing log ingestion API; its log story consumes host journals.
    `doc/netdata_metrics_backend.md`'s Logging section documents the
    journald pairing and why an in-repo docker-tier test would have to
    fake exactly the part that matters.
  Verified per this section's testing requirement: 14 unit cases across
  three binaries (injected poster/sender seams), and the three scenario
  tests each gained a logs case asserting through the agent's own query
  API/output (Loki query_range, LogsQL, Telegraf's file output) — all
  green in smoke-workflow run 31676479371 (fully green dispatch,
  August 13, 2026).

### Minor Enhancements

- [x] **State machine examples** — counter, register, replicated log, and
  distributed lock examples for documentation/demonstration purposes
  (all four now have test targets)
- [x] **libfiu integration** — fault injection chaos testing; spec at
  `.kiro/specs/libfiu-integration/`; 21 tasks complete: CMake detection,
  `fiu_do_on` fault points in persistence/network/state machine, RAII fault
  profiles, safety assertion helpers, smoke + profile + 8 safety/liveness tests
- [x] **Docker chaos testing** — real multi-node `chaos_node` cluster; TCP RPC +
  file persistence + HTTP control plane + libfiu TCP remote; Docker packaging;
  C++ harness (`harness.hpp`, `os_faults.hpp`, `fault_control.hpp`) with
  injectable `CmdExecutor`/`HttpGet`/`HttpPost` stubs for unit testing;
  32 harness unit tests (`docker_chaos_harness_unit_tests`,
  `docker_chaos_fault_control_unit_tests`) registered in CTest; 7 chaos scenario
  tests (election recovery, crash recovery, network degradation, AZ partition,
  persistence faults, safety assertions, leadership stability) + 3 DNS discovery
  scenario tests + 3 DNS-SD discovery scenario tests + 3 poco_peer_discovery
  scenario tests; Podman runtime support and rootless Podman compatibility;
  25 original tasks + 5 expansion tasks complete;
  spec at `.kiro/specs/docker-chaos/`
- [x] **`docker/chaos_node/Dockerfile` couldn't actually build `chaos_node`**
  — fixed via `.kiro/specs/chaos-node-host-build/`: `chaos_node` is now
  built once on the host (the project's real, vcpkg-based CMake
  configuration, same as `ci.yml`) and `docker/chaos_node/Dockerfile`
  packages the already-built binary into a single runtime-only stage —
  no in-container compiler/CMake/folly-apt-install attempt left to
  fail. Confirmed on real arm64 hardware: `docker-chaos-image` now
  builds and tags `kythira-chaos-node:dev` successfully. Also unblocks
  `docker-otlp-collector-tests`, which reuses this image.
- [x] **`poco_peer_discovery_unit_test` / `poco_discovery_node` couldn't
  actually build** — `poco_peer_discovery_unit_test` showed as
  `***Not Run` in `ctest` rather than a real pass/fail, which turned
  out to be masking two stacked bugs. First, its object file and
  executable were stale 0-byte artifacts left by an interrupted build
  days earlier, silently never rebuilt since (Ninja's mtime tracking
  never noticed). Forcing a genuinely clean rebuild surfaced the real
  compile error: a malformed computed `#include` —
  `boost/mpl/aux_/preprocessed/(gcc/or.hpp)`, literal parentheses
  included. Root cause: `POCO_DNSSD_INCLUDE_DIRS` pointed at the
  *source tree's* `vcpkg_installed/.../include` (where Poco/DNSSD's
  manually-built headers actually live, since DNSSD isn't a real vcpkg
  port), which also contains a full, independently-extracted second
  copy of every other vcpkg package — including an older, unpatched
  `boost/mpl`/`boost/config` whose parenthesized computed-include
  macros (`#define BOOST_SLIST_HEADER (<ext/slist>)` etc.) don't
  survive `BOOST_PP_STRINGIZE` on Clang. The build tree's own
  `vcpkg_installed/` (populated fresh per build) has the patched,
  working version of the same files; exposing the source tree's copy
  via an extra `-I` let the compiler pick up the broken one instead.
  `cmd/poco_discovery_node/main.cpp` — the actual production binary,
  not just this test — had the identical latent gap (never added a
  Poco DNSSD include path at all, per an incorrect comment claiming
  vcpkg's toolchain covered it automatically) and could not compile on
  `main` either, masked the same stale-artifact way. Fixed by pointing
  `POCO_DNSSD_INCLUDE_DIRS` at a build-tree shim directory containing
  only a symlink to the `Poco/DNSSD` subtree specifically, never
  exposing the rest of that directory (boost included) to any
  consumer's search path. Verified: both targets build and link from a
  genuinely clean rebuild; the test's 32 cases pass; full local `ctest`
  (mirroring CI's exact filter) went from 379/380 to a clean 380/380.
  PR #76.
- [x] **PreVote extended to `tls_tcp_rpc_*` and the in-memory
  simulator** — `network_client_with_pre_vote`/
  `network_server_with_pre_vote` (`include/raft/network.hpp`) were
  previously implemented for `tcp_rpc_client`/`tcp_rpc_server` only;
  TLS-backed (`ca_cluster_node`) and simulator-backed clusters fell
  back to the pre-PreVote behavior via `if constexpr`. Extended to
  both: `tls_tcp_rpc.hpp`'s `server_impl` gained a `pv_fn`/
  `register_request_pre_vote_handler()`/dispatch branch mirroring its
  existing RequestVote handling, and the public `tls_tcp_rpc_client`/
  `tls_tcp_rpc_server` handles gained `send_request_pre_vote()`/
  `register_request_pre_vote_handler()` wrappers around
  `client_impl::call()`'s existing generic template (no transport-level
  change needed there). `simulator_network.hpp`'s client/server got the
  same treatment, including the server's try-each-deserializer dispatch
  loop. Confirmed genuinely exercised, not just concept-satisfying:
  `ca_cluster_node_rpc_tls_restart_test`'s log shows real
  `Starting pre-vote round` / `Granting pre-vote` traffic over the mTLS
  transport.

  Extending PreVote to the simulator surfaced one real, previously-latent
  bug: `peer2peer_catch_up_stale_source_safety_property_test.cpp`
  gave nodes 4/5 an artificially long (~10 minute) "dormant"
  `election_timeout` purely to stop them from spontaneously campaigning
  — but `handle_request_pre_vote()`'s leader-stickiness check
  (`raft.hpp`) also keys off that same per-node `_election_timeout`,
  so an effectively-infinite dormant value meant those nodes could
  never grant node 3's later, legitimate pre-vote either, once the
  simulator started actually enforcing PreVote (test previously fell
  back to real elections, which don't have this check). Fixed by
  switching nodes 4/5 to the test's normal fast config — safe because
  neither node ever has its own `check_election_timeout()` called
  anywhere in this file, so the dormant trick was never actually needed
  for its stated purpose here, only harmful once PreVote reached this
  transport. Four other test files share the identical
  `make_dormant_config()` pattern
  (`peer2peer_catch_up_membership_sync_property_test.cpp`,
  `peer2peer_catch_up_partition_reconnect_property_test.cpp`,
  `peer2peer_catch_up_property_test.cpp`,
  `tcp_gossip_transport_catch_up_property_test.cpp`) but *do* drive
  their "dormant" node's timer directly, relying on the timeout gap for
  deterministic race-losing — each verified to pass reliably as-is (3
  runs each) since none currently ask a recently-contacted dormant node
  to grant a pre-vote to a new candidate, but they carry the same
  latent design tension and could need the same fix if a future change
  to any of those scenarios introduces that interaction.
  **Resolved October 4, 2026:** all four now give the would-be dormant
  node the normal fast config and tick it through the new
  `node::check_peer_catch_up()`, which runs only the gossip and catch-up
  half of `check_election_timeout()`. Nothing in them leans on a stretched
  election timeout any more. The partition-reconnect test turned out to
  depend on it: node3's ten-minute stickiness window was the only thing
  refusing node2's pre-vote while node1 sent no heartbeats, so its heal
  loop now ticks all three nodes through `check_peer_catch_up()`.

  Verified: full local `ctest` (CI's exact filter,
  `--repeat until-pass:3`) 380/380 passing; the newly-fixed test alone
  run 5× and each of the four still-passing sibling files run 3× each
  to confirm reliability, not just a lucky single pass.
- [x] **`dns_discovery_test`'s `stopped_node_absent_after_deregister` was
  never actually a timing flake** — first suspected as one (found while
  re-verifying the `peer_ids()` `SIGSEGV` fix, see the July 18, 2026
  changelog entry, via a real `arm64-docker-smoke-test.yml`
  `workflow_dispatch` run, ID 29664536952: after `docker stop`-ing
  node1, a fixed 3 s wait then a single `/peers` check on the survivors
  saw 2 peers instead of 1). A poll-with-timeout rewrite (20 s via a new
  `wait_peer_count()` helper, mirroring the file's existing
  `wait_all_healthy()` shape) is a real improvement on its own merits
  regardless, but re-verifying *that specific fix* on real arm64
  hardware showed the exact same symptom even after the full 20 s —
  proof this was never about BIND9 being slow. Diagnostics (peer-ID
  trajectory logging, timing the `docker stop` call itself, dumping
  node1's own container logs, and finally logging the previously
  bare-`catch (...) {}`-swallowed deregistration exception) traced it
  through two wrong turns to the actual bug, all in
  `include/raft/rfc2136_ldns_discovery.hpp`'s `send_update()`:
  - The per-RR `CLASS` field was never explicitly set, defaulting to
    `IN` (correct for an add, which is why registration always worked)
    but making a delete request malformed — `CLASS IN` + empty RDATA +
    `TTL 0` matches none of RFC 2136's three valid update-record
    shapes. BIND9 correctly rejected it with a non-`NOERROR` rcode,
    previously invisible since nothing logged the caught exception.
  - Fixing that to `CLASS ANY` (RFC 2136 §2.5.2 "Delete An RRset") let
    the DELETE succeed, but with the wrong scope: `shared_name` is one
    DNS name shared by all three nodes (a round-robin RRset, one A
    record per node), and an RRset-wide delete wiped out *every*
    node's registration, not just node1's — survivors' peer counts
    went from a stuck 2 to an immediate but still-wrong 0.
  - The actual fix: RFC 2136 §2.5.4 "Delete An RR From An RRset" —
    `CLASS NONE`, `TTL 0`, RDATA set to the exact value being removed
    (previously skipped entirely for deletes, only ever pushed for
    adds). Confirmed on real arm64 hardware (run 29758502129): both
    survivors report the correct peer count *immediately* (`t=0ms`),
    no polling delay needed at all, `*** No errors detected`.
  Also fixed as a permanent (not just diagnostic) improvement:
  `rfc2136_ldns_discovery`'s destructor now logs a caught deregistration
  exception to stderr instead of silently swallowing it — this exact
  class of failure was completely invisible in production, not just in
  this test, before that. `dns_sd_discovery_test.cpp`'s analogous
  `dead_node_absent_after_freshness_expiry` case was checked and
  doesn't share any of this — different mechanism entirely (local TTL/
  freshness-timestamp comparison, no DNS UPDATE involved).
- [x] **`chaos_node` scenario tests: leader re-election after `docker
  kill` can time out** — found while verifying the Dockerfile fix
  above (real `arm64-docker-smoke-test.yml` runs,
  `.kiro/specs/chaos-node-host-build/` Task 5), then chased through a
  chain of four further real bugs, each surfaced only because the
  previous fix let CI get one step further than before:
  - `/command`'s wire format didn't match
    `test_key_value_state_machine::apply()`'s parser; `fiu_rc_tcp`'s
    client used `inet_pton()`, which never resolves the hostname
    `"localhost"` it's actually called with (both fixed first, see
    that spec's Task 5 writeup).
  - `include/raft/tcp_rpc.hpp`'s `connect_to()` genuinely did not
    bound `connect()`'s own blocking time on Linux (`SO_SNDTIMEO`/
    `SO_RCVTIMEO` don't apply to the `connect()` syscall itself) —
    fixed with a non-blocking `connect()` + `poll()` pair that
    actually enforces the configured timeout, mirrored in
    `tls_tcp_rpc.hpp`.
  - `tcp_rpc_client`'s RPC dispatch was synchronous and sequential
    (one call blocked the next) — fixed to dispatch via a private
    `folly::CPUThreadPoolExecutor`.
  - Fixing the connection timeout let a real Raft protocol gap
    surface: a stale, partitioned-off node rejoining with an
    ever-climbing term forced the live-majority leader to step down
    repeatedly (the "disruptive server" problem, Ongaro's
    dissertation §9.6) — fixed by implementing the full PreVote
    extension (`types.hpp`/`network.hpp`/`json_serializer.hpp`/
    `tcp_rpc.hpp`/`raft.hpp`), gated as a strictly optional
    network-concept extension so other transports are unaffected.
  - PreVote's own verification then surfaced one more liveness bug: a
    newly-elected leader got stuck at its inherited `commit_index`
    forever, since `advance_commit_index()` correctly refuses to
    commit an entry directly unless it's from the leader's own
    current term (Raft §5.4.2) and a leader that appends nothing of
    its own never satisfies that check — fixed by having
    `become_leader()` append a no-op barrier entry
    (`entry_type::no_op`) in its new term.
  - **Result**: `workflow_dispatch` run 29693678147 shows all 7
    `docker_chaos` scenario-test binaries — including the 3 previously
    unreachable ones (`az_partition_test`, `persistence_faults_test`,
    `safety_assertions_test`) plus `network_degradation_test` and
    `leader_crash_and_reelection` itself — passing cleanly on real
    arm64 hardware.
- [x] **Memory usage profiling** — optional optimization pass. Done
  November 20, 2026: `kythira_node` with the DynamoDB and KMS modules on a
  three-node cluster under steady load, under heaptrack. Found and fixed
  persistent groups (DynamoDB, KMS, HSM, ledger) never compacting their
  Raft logs on RocksDB, and a per-RPC allocation in the serializers'
  `media_type()`; no leaks. Kinesis, Redis, SQS and SNS were not covered
  (Folly-only or not yet on `main`). Results, method and tools:
  [memory_profiling.md](memory_profiling.md), `scripts/memory-profile/`.

---

## Historical Notes

Full task-by-task implementation history is preserved in the spec files under
`.kiro/specs/`. Per-component status details are in `doc/RAFT_IMPLEMENTATION_STATUS.md`,
`doc/RAFT_TESTS_FINAL_STATUS.md`, and `doc/PERFORMANCE_VALIDATION.md`. A dated log of
what changed and why is kept in [CHANGELOG.md](CHANGELOG.md).
