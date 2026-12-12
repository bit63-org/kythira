# Design Document — Split the Heaviest Translation Units

## Overview

Three changes, in order of payoff:

1. **One stack instantiation per TU.** Files that instantiate several stacks
   are split so each stack compiles in parallel with the others. The pattern
   is the one `cmd/chaos_node/run_node.hpp` already uses.
2. **Pool only what is heavy.** `JOB_POOL_COMPILE` is a target property, so
   today every TU of a pooled target is serialised, including cheap ones
   (`cmd/chaos_node/CMakeLists.txt` notes that `main.cpp`, 58 s, is pooled
   only because its target is). Heavy TUs move into an `OBJECT` library that
   carries the pool; the rest of the target compiles freely.
3. **Compile shared stacks once.** Where a daemon and its `kythira_node`
   module instantiate the same stack, the instantiation lives in one library
   both link.

None of this reduces the work a stack instantiation costs. That is what
`.kiro/specs/shared-raft-instantiations/` (fewer instantiations) and
`.kiro/specs/test-optimization-level/` (cheaper code generation for tests)
are for. This spec moves the work off the critical path.

## Component 0: Inventory (Requirement 1)

A throwaway workflow on a scratch branch runs one cold build per compiler
with `KYTHIRA_COMPILER_LAUNCHER=none`, `-G Ninja`, `-j1` for the pooled
targets' TUs (so RSS readings are not polluted by neighbours), and
`scripts/sample-build-memory.sh 5` in the background. A small script joins
`.ninja_log` (edge start/end) with the sampler's per-process peaks, keyed by
the TU path the sampler already prints.

For each TU over 60 s it also runs clang's `-ftime-trace` once and records
which `multi_raft<...>`, `node<...>`, transport server/client and module
instantiations dominate, using the same Python summary the PCH analysis used
(sum `InstantiateClass` / `InstantiateFunction` events by template name).

Output: a table in this file, with commit, runner class and backend.

### Measured inventory (task 1, December 11, 2026)

Commit `712f9fe` (`main`), `ci_full_defconfig`, Release, Folly for clang++-18
and g++-14, stdexec for g++-13. Run 48850132762 of the throwaway
`tu-inventory.yml` on branch `claude/project-thread-kckph0-tu-inventory`
(never merged): every compile edge (including `EXCLUDE_FROM_ALL` targets, see finding 2)
dealt round-robin into six shards per compiler, each on a GitHub-hosted x64 runner (4 vCPU, 16 GiB + 24 GiB swap),
no compiler cache, nothing linked. Time and peak RSS come from
`/usr/bin/time` around each compiler process, so RSS is exact per TU at the
normal `-j` (the `-j1` in Component 0 above was only there to keep a
sampler's readings clean). Clang also wrote `-ftime-trace` for every TU.
Hosted runners, not bit63, so the TUs do not share a host with other jobs;
times on a busy bit63 pod are longer. One g++-13 shard lost its runner and
is being re-run, so that column lacks about a sixth of the TUs.

| Leg | TUs | Summed compile | `heavy_tu` TUs | Their summed compile (serial floor) | Largest RSS |
|---|---|---|---|---|---|
| clang++-18 | 1,160 | 752 min | 119 | 292 min | 5.8 GiB |
| g++-14 | 1,162 | 706 min | 119 | 289 min | 12.5 GiB |
| g++-13 stdexec (5 of 6 shards) | 975 | 956 min | 103 | 443 min | 14.9 GiB |

The pool's members alone add up to about 4.8 hours of compile on each Folly
leg, and the pool runs them one at a time. That is the floor of a cold
build's serial tail whatever `-j` is, and the reason a cold leg takes hours.

Against Requirement 2's budget (120 s and 3 GiB on g++-14), 109 TUs are
over: 68 on time and 106 on RSS. 80 of the 109 are pooled.

Findings that change the plan:

1. **The optimizer and code generation are the cost, not template
   instantiation, and Raft is a small part of either.** The report's "top
   instantiations" column sums every nested event of a template, so a
   recursive one such as `boost::asio::async_initiate<>` is counted once per
   nesting level and the column overstates it several times over (a local
   clang++-18 trace of `run_cbor_file.cpp` gives 332 s summed against 59 s
   as a union of intervals, in a 629 s compile). That trace splits the TU
   into 132 s of frontend, all of it under the one `serving_factory_for<>`
   instantiation, and 496 s of backend: 319 s optimizing and 177 s
   generating code, spread over about 200,000 functions, of which Asio and
   Beast composed operations are many but no one component dominates.
   `kythira::node<>` and `multi_raft<>` together account for 2-14% in the
   heavy TUs (a lower bound: optimizer and frontend events above the 200 us
   trace granularity). So what a TU costs follows how much code it
   instantiates in total, and the lever is compiling each stack once
   (finding 2 and Component 3) rather than carving the transport out of it.
2. **Some sources appear twice, but few are real duplicates.** The
   inventory compiled every edge in `build.ninja`, including
   `EXCLUDE_FROM_ALL` targets. Six `services/redis/cmd/redis_gateway_node/`
   sources (`run_cbor_file`, `run_cbor`, `run_cbor_node`, `run_json`,
   `catalog_group_standalone`, `membership_group_standalone`) appear twice
   because `redis_gateway_node_snapshot` compiles all of
   `redis_gateway_node`'s sources again with the transaction and snapshot
   isolation defines. That target is `EXCLUDE_FROM_ALL` and only the Redis
   Module workflow's `docker-txn-chaos-tests` job builds it, so a default
   build does not pay for it, and the different defines mean the two
   copies are different code. Its copies account for roughly 18-30 min of
   the clang pooled total above (which copy is the snapshot one is not
   recorded), so a default build's pooled floor is about 260-275 min on
   clang. The duplicates a default build does compile are `iam_auth.cpp`,
   `config.cpp` and `layer_capacity_docker.cpp`, built once for
   `redis_gateway_node` and once for `kythira_redis_module` with the same
   defines (`iam_auth.cpp`: 249 s and 191 s on clang), and the
   `tests/multi_raft_*` variants that compile one source twice with
   different defines on purpose. A bigger duplicate hides under different
   file names: the daemon's CBOR host, `standalone_host<cbor_wire>`, is the
   same type as `service_node::kythira_node_host`, so `run_cbor.cpp`,
   `run_cbor_file.cpp` and the CBOR half of the two `*_standalone.cpp`
   files instantiate exactly the code `redis_module_memory.cpp`,
   `redis_module_file.cpp`, `membership_group_node.cpp` and
   `catalog_group_node.cpp` do (a local build of `run_cbor_file.cpp` and
   `redis_module_file.cpp` emits the same 52,259 weak symbols). That is
   about 21 min of clang, 17 of g++-14 and 40 of g++-13 stdexec per cold
   leg, all pooled. Task 4 compiles all of it once.
3. **A daemon and its module registrar cost the same.** `iam_node/main.cpp`
   375 s and `iam_module_registrar.cpp` 371 s; DynamoDB 318 s / 362 s;
   Kinesis `run_host` 279 s / registrar 277 s; SNS 234 s / 237 s; metal
   187 s / 177 s (clang). Each pair instantiates the same service stack.
   Sharing it (Component 3) removes half.
4. **The CA cluster node is no longer a top item.** `ca_cluster_node/main.cpp`
   measured 111 s / 1.2 GiB on clang and 90 s / 2.5 GiB on g++-14, unpooled.
   It is under the budget on g++-14, so task 2 moves to the end.
5. **g++-13 under stdexec is the RSS outlier.** 14-15 GiB for the DynamoDB
   and Redis stacks, against 8-12 GiB on g++-14. `http_append_entries_batch_test`
   takes 1,429 s there against 317 s on clang.
6. **Three unpooled TUs exceed 7 GiB on g++-13**: the Kinesis and DynamoDB
   `iam_auth.cpp` (7.7 and 8.3 GiB) and `iam_embedded_replica_test.cpp`
   (9.0 GiB). They are candidates for the pool, or for the split that
   shrinks them, under Requirement 4.

The 45 slowest TUs (largest time on any leg; seconds / GiB peak RSS):

| TU | Pool | clang++-18 s / GiB | g++-14 s / GiB | g++-13 stdexec s / GiB | node / multi_raft (clang) |
|---|---|---|---|---|---|
| `tests/http_append_entries_batch_test.cpp` | heavy_tu | 317 / 2.3 | 181 / 5.8 | 1429 / 11.8 | 14% / 10% |
| `services/redis/cmd/redis_gateway_node/redis_module_file.cpp` | heavy_tu | 723 / 5.7 | 600 / 12.0 | 1184 / 12.3 | 2% / 1% |
| `services/iam/cmd/iam_node/main.cpp` | heavy_tu | 375 / 3.4 | 314 / 6.9 | 809 / 10.2 | 3% / 3% |
| `services/iam/cmd/iam_node/iam_module_registrar.cpp` | heavy_tu | 371 / 3.4 | 294 / 6.9 | 772 / 9.8 | 3% / 3% |
| `services/redis/cmd/redis_gateway_node/run_cbor_file.cpp` | heavy_tu | 575 / 5.8 | 760 / 12.5 | 598 / 14.5 | 2% / 2% |
| `services/redis/cmd/redis_gateway_node/run_cbor_file.cpp` | heavy_tu | 423 / 5.6 | 668 / 12.1 |  | 2% / 1% |
| `services/dynamodb/cmd/dynamodb_gateway_node/main.cpp` | heavy_tu | 318 / 4.4 | 365 / 10.3 | 645 / 14.9 | 2% / 2% |
| `services/redis/cmd/redis_gateway_node/catalog_group_standalone.cpp` | heavy_tu | 324 / 3.0 | 269 / 6.3 | 636 / 14.2 | 11% / 10% |
| `services/redis/cmd/redis_gateway_node/membership_group_standalone.cpp` | heavy_tu | 113 / 2.1 | 146 / 4.1 | 608 / 10.3 | 10% / 9% |
| `services/dynamodb/tests/dynamodb_migration_paths_test.cpp` | heavy_tu | 310 / 3.8 | 344 / 8.4 | 583 / 14.2 | 3% / 3% |
| `services/dynamodb/cmd/dynamodb_gateway_node/dynamodb_module_registrar.cpp` | heavy_tu | 362 / 4.5 | 418 / 10.3 | 545 / 14.6 | 2% / 2% |
| `services/redis/cmd/redis_gateway_node/run_cbor.cpp` | heavy_tu | 383 / 2.9 | 251 / 6.2 | 524 / 10.4 | 5% / 5% |
| `services/dynamodb/tests/dynamodb_gateway_cluster_test.cpp` | heavy_tu | 272 / 3.8 | 309 / 8.4 | 520 / 14.2 | 2% / 2% |
| `services/redis/cmd/redis_gateway_node/redis_module_memory.cpp` | heavy_tu | 260 / 2.8 | 182 / 6.2 | 508 / 8.3 | 4% / 5% |
| `services/dynamodb/tests/dynamodb_segment_layer_test.cpp` | heavy_tu | 288 / 3.7 | 336 / 8.3 | 489 / 13.9 | 3% / 3% |
| `services/kinesis/cmd/kinesis_gateway_node/iam_auth.cpp` | - | 252 / 2.0 | 150 / 4.1 | 440 / 7.7 | 6% / 7% |
| `services/dynamodb/tests/dynamodb_strong_cluster_test.cpp` | heavy_tu | 280 / 3.7 | 371 / 8.4 | 436 / 14.2 | 3% / 3% |
| `services/dynamodb/tests/dynamodb_migration_test.cpp` | heavy_tu | 282 / 3.7 | 370 / 8.4 | 436 / 14.2 | 3% / 3% |
| `tests/kythira_node_host_test.cpp` | heavy_tu | 254 / 1.7 | 165 / 3.7 | 430 / 9.3 | 12% / 11% |
| `services/kinesis/cmd/kinesis_gateway_node/run_host.cpp` | heavy_tu | 279 / 3.7 | 259 / 8.2 | 384 / 13.5 | 3% / 2% |
| `services/redis/cmd/redis_gateway_node/catalog_group_node.cpp` | heavy_tu | 151 / 2.6 | 147 / 5.9 | 374 / 10.5 | 8% / 6% |
| `services/dynamodb/cmd/dynamodb_gateway_node/iam_auth.cpp` | - | 159 / 1.9 | 158 / 4.0 | 373 / 8.3 | 6% / 6% |
| `services/redis/cmd/redis_gateway_node/run_json.cpp` | heavy_tu | 225 / 2.9 | 260 / 6.2 | 369 / 10.6 | 4% / 5% |
| `tests/bench_rows/beast_cbor.cpp` | heavy_tu | 227 / 2.1 | 147 / 4.2 | 369 / 9.8 | 7% / 9% |
| `services/kinesis/cmd/kinesis_gateway_node/kinesis_module_registrar.cpp` | heavy_tu | 277 / 3.7 | 280 / 8.2 | 356 / 12.4 | 3% / 3% |
| `services/redis/cmd/redis_gateway_node/membership_group_standalone.cpp` | heavy_tu | 192 / 2.1 | 116 / 4.1 | 356 / 13.1 | 11% / 10% |
| `services/redis/cmd/redis_gateway_node/membership_group_node.cpp` | heavy_tu | 137 / 1.9 | 116 / 3.9 | 342 / 8.2 | 7% / 8% |
| `services/metal/cmd/metal_node/main.cpp` | heavy_tu | 187 / 2.6 | 175 / 6.3 | 340 / 9.9 | 4% / 4% |
| `services/sns/cmd/sns_node/sns_module_registrar.cpp` | heavy_tu | 237 / 3.3 | 235 / 6.9 | 329 / 12.3 | 3% / 3% |
| `services/sns/cmd/sns_node/main.cpp` | heavy_tu | 234 / 3.3 | 213 / 6.9 | 322 / 12.4 | 3% / 3% |
| `services/redis/cmd/redis_gateway_node/iam_auth.cpp` | heavy_tu | 249 / 2.4 | 142 / 5.2 | 302 / 8.9 | 4% / 5% |
| `services/redis/tests/cache_http_front_end_test.cpp` | heavy_tu | 302 / 3.9 | 264 / 8.2 |  | 2% / 1% |
| `services/redis/cmd/redis_gateway_node/run_json.cpp` | heavy_tu | 158 / 2.8 | 167 / 6.2 | 292 / 10.6 | 4% / 4% |
| `services/metal/cmd/metal_node/metal_module_registrar.cpp` | heavy_tu | 177 / 2.6 | 170 / 6.3 | 292 / 9.9 | 3% / 3% |
| `services/redis/cmd/redis_gateway_node/run_cbor.cpp` | heavy_tu | 155 / 2.8 | 170 / 6.2 | 288 / 10.5 | 4% / 5% |
| `services/sqs/cmd/sqs_node/main.cpp` | - | 286 / 2.1 | 187 / 4.0 | 231 / 3.6 | 0% / 0% |
| `tests/bench_rows/httplib_cbor.cpp` | heavy_tu | 176 / 1.9 | 114 / 3.7 | 264 / 7.0 | 10% / 7% |
| `services/redis/tests/redis_script_test.cpp` | heavy_tu | 122 / 1.7 | 168 / 4.1 | 262 / 7.6 | 10% / 7% |
| `services/redis/tests/bench_rows/txn_snapshot_fabric.cpp` | heavy_tu | 79 / 2.0 | 101 / 3.9 | 261 / 7.4 | 9% / 7% |
| `services/iam/tests/iam_embedded_replica_test.cpp` | - | 99 / 1.9 | 112 / 4.2 | 257 / 9.0 | 5% / 6% |
| `services/redis/tests/redis_pubsub_test.cpp` | heavy_tu | 153 / 1.7 | 136 / 3.9 | 257 / 7.0 | 11% / 7% |
| `services/metal/tests/metal_module_test.cpp` | heavy_tu | 179 / 2.6 | 166 / 5.4 | 256 / 11.1 | 3% / 4% |
| `tests/multi_raft_driver_agreement_test.cpp` | heavy_tu | 177 / 2.1 | 101 / 4.3 | 250 / 9.9 | 7% / 7% |
| `tests/bench_rows/beast_json.cpp` | heavy_tu | 167 / 2.1 | 98 / 4.2 | 246 / 9.8 | 7% / 8% |
| `tests/raft_batched_durable_writes_test.cpp` | - | 84 / 0.8 | 55 / 1.8 | 243 / 5.8 | 31% / 0% |

The full report, every TU over 60 s and the Raft bundle tables, is
`inventory-2026-12-11.md` beside this file.

## Component 1: The extern-template split (Requirement 3.1, 3.2)

For a daemon with a templated `run<Types>`:

```cpp
// run_ca_cluster_node.hpp
template<typename Types>
auto run_ca_cluster_node(ca_cluster_node_config cfg, ...) -> int;

extern template auto run_ca_cluster_node<ca_cluster_raft_types_tls>(...) -> int;
extern template auto run_ca_cluster_node<ca_cluster_raft_types_plain>(...) -> int;

// run_tls.cpp
#include "run_ca_cluster_node_impl.hpp"   // the template body
template auto run_ca_cluster_node<ca_cluster_raft_types_tls>(...) -> int;
```

`main.cpp` includes only the declaration header, never the `_impl.hpp`, so
it stops parsing the Raft and transport implementation headers at all. That
is a parse-time win on top of the backend win, and it means a CLI change
recompiles one cheap TU.

Where the stack is chosen at run time from a fixed set (as with the CA's TLS
and plain variants, or Redis's persistence modes), `main.cpp` calls the
right instantiation through a `switch` or a factory table built at startup.
That is one call per process, not per request (Requirement 3.4).

When a stack is gated by a Kconfig symbol, its `run_*.cpp` file is added to
the target under the same `if()` that gates the code today, and the `extern
template` line sits under the same `#if` (Requirement 5.3).

## Component 2: Pool only the heavy TUs (Requirement 4)

```cmake
add_library(ca_cluster_node_stacks OBJECT run_tls.cpp run_plain.cpp)
target_link_libraries(ca_cluster_node_stacks PRIVATE <same deps as the exe>)
set_target_properties(ca_cluster_node_stacks PROPERTIES JOB_POOL_COMPILE heavy_tu)

add_executable(ca_cluster_node main.cpp)
target_link_libraries(ca_cluster_node PRIVATE ca_cluster_node_stacks ...)
```

The exe target loses its `JOB_POOL_COMPILE`. A stack TU leaves the pool only
when Component 0's re-measurement puts it under the RSS threshold
(Requirement 4.1). The `OBJECT` library keeps the stacks inside the same
executable with no change to linking or symbol visibility.

The order note in the top-level `CMakeLists.txt` (pooled targets declared
first so the chain starts at step 1) still applies: the stack libraries are
declared where their exe is today.

## Component 3: One instantiation shared by daemon and module (Requirement 3.3)

For each service, compare the stack types `<svc>_node` uses with those
`kythira_<svc>_module` uses (Component 0 lists both). Where they match, the
instantiation moves into a `STATIC` library under `services/<svc>/` that
both link. Where they differ (for example, the module runs on
`kythira_node`'s host types and the daemon on its own), nothing changes and
the design table says so.

## Component 4: The budget report (Requirement 2.3)

`scripts/report-slow-tus.py` reads `build/.ninja_log` and the sccache server
log CI already keeps (`sccache_misses.py` parses the same log), takes the
compile edges that were misses, and prints those over the budget to the job
summary. It runs in the existing "sccache statistics" step. It never fails
the job.

## Correctness Properties

1. Every binary's `--help` output and option set is byte-identical before
   and after (checked by diffing `--help` for every daemon in task 7).
2. `ctest -N` lists the same test names before and after.
3. Every Kconfig variant CI builds still builds.

## Testing Strategy

The splits are refactors, so the existing suites are the test: every
`Build & Test` leg, `config-variants`, `no-folly`, `future-backend-compat`,
the module workflows and the container suites for the services touched. No
new unit tests are needed beyond Correctness Property 1's `--help` diff,
which runs once in task 7.

## Risks

- **A stack that alone exceeds the budget.** Splitting cannot help it. It is
  recorded, left in the pool, and passed to `shared-raft-instantiations` or
  `test-optimization-level`.
- **Link time.** More object files per executable change nothing material
  under mold; Component 0 records link time so a regression would show.
- **Stale pool comments.** The top-level RSS table is long and precise;
  Requirement 4.2 makes updating it part of the same commit.
