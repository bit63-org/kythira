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

### Initial candidate list (to be confirmed by Component 0)

| TU | Why it is expensive | Planned change |
|---|---|---|
| `cmd/ca_cluster_node/main.cpp` (3,029 lines, 184 s) | `run_ca_cluster_node<ca_cluster_raft_types_tls>` and `<..._plain>` both instantiated here, plus all CLI and config code | `run_ca_cluster_node.hpp` with `extern template`; `run_tls.cpp`, `run_plain.cpp`; `main.cpp` keeps CLI only |
| `services/iam/cmd/iam_node/main.cpp` (267 lines, 468 s, 2.9 GB) | IAM raft stack over the Beast transport, `node_host`, `node_runner` and the module, all in the file with option parsing | `run.cpp` with the stack; `main.cpp` with CLI; check whether `kythira_iam_module` instantiates the same stack and share it if so |
| DynamoDB, Kinesis, KMS, HSM, SQS, ledger node mains and `kythira_<svc>_module` registrars | same shape as IAM: stack + CLI in one TU, daemon and module each instantiate | same as IAM, per service |
| `services/redis/cmd/redis_gateway_node/run_cbor_*.cpp`, `redis_module_registrar.cpp` | already one stack per file; each stack alone is 4-8 min on g++-14 | measure; candidates for Requirement 3.3 sharing between `redis_gateway_node` and `kythira_redis_module` |
| `services/dynamodb/tests/dynamodb_{gateway_cluster,strong_cluster,migration,raft_backend}_test.cpp` | each instantiates the gateway stack over in-process clusters | find whether they instantiate the same stack types; if so, move that instantiation to a test support library (overlaps `shared-raft-instantiations`) |
| `services/redis/tests/redis_gateway_integration_test.cpp` (231 s) | gateway cluster stack | same as DynamoDB tests |
| `tests/three_way_http_transport_equivalence_test.cpp` (193 s) | three transports' stacks in one TU | one transport per TU, linked into the same executable, as `tests/bench_rows/` did |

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
