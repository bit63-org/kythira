# Implementation Plan — Split the Heaviest Translation Units

## Status: 8/8 tasks complete

**Last Updated**: December 14, 2026 (task 2: `ca_cluster_node`'s two
stacks compile apart from `main.cpp`; task 3 closed; task 5: the HTTP
transport tests share their transport instantiations, and two more Redis
tests share the gateway bundles; task 6: the slow-TU report; task 7:
behaviour unchanged).

## Overview

Measure every heavy TU cold, split the worst ones by stack instantiation,
pool only the TUs that still need it, and measure the serial tail again.

Reference material to read before starting:
- `.kiro/specs/heavy-translation-unit-split/design.md`.
- The top-level `CMakeLists.txt` comment above `JOB_POOLS heavy_tu=1`, with
  its per-TU RSS table.
- `cmd/chaos_node/run_node.hpp` and `run_node_*.cpp`: the extern-template
  split to copy.
- `tests/bench_rows/` and `tests/CMakeLists.txt`'s
  `kythira_wire_multi_raft_bench()`: a test split that kept one executable.

## Task Dependency Graph

```json
{
  "waves": [
    {"wave": 1, "tasks": [1], "description": "Cold inventory of every heavy TU; fixes the order of the rest"},
    {"wave": 2, "tasks": [2, 3, 4, 5], "description": "Independent splits, one PR each, worst first"},
    {"wave": 3, "tasks": [6], "description": "Slow-TU report in CI"},
    {"wave": 4, "tasks": [7, 8], "description": "Behaviour check and the after measurement"}
  ]
}
```

## Tasks

- [x] 1. Cold inventory (Requirement 1)
  - Throwaway workflow on a scratch branch: cold builds of `main` with
    `ci_full_defconfig` on clang++-18 and g++-14 x64 (Folly), and g++-13 x64
    (stdexec) for RSS; Ninja, compiler launcher `none`, the memory sampler at
    5 s.
  - Join `.ninja_log` with sampler peaks; add `-ftime-trace` for every TU over
    60 s and list its dominant instantiations.
  - Record the table in `design.md`, replacing the candidate list, and
    re-order tasks 2-5 by cost.
  - _Requirements: 1.1, 1.2, 1.3_
  - Done December 11, 2026: run 48850132762, table and findings in
    `design.md` ("Measured inventory"), full report in
    `inventory-2026-12-11.md`. Hosted runners instead of bit63, exact
    per-process RSS instead of the sampler. Link time is not measured (the
    run builds compile edges only); mold link time was measured by
    `.kiro/specs/mold-linker/`.
  - **Order of tasks 2-5 by measured cost:** 4 (Redis gateway: the most
    pooled clang time of any service, including the
    `EXCLUDE_FROM_ALL` snapshot variant's copies; see design.md finding 2), then 3 (service daemons
    and registrars, in the order IAM, DynamoDB, Kinesis, SNS, metal, SQS;
    KMS, HSM and ledger have no daemon TU over 60 s), then 5 (heavy tests, DynamoDB
    cluster tests first), then 2 (`ca_cluster_node/main.cpp`, now 111 s and
    under the g++-14 budget). Each stack's cost is
    mostly optimizer and code generation over everything it instantiates
    (design.md finding 1), so compiling a stack once for every target that
    uses it saves more than splitting one stack across files.

- [x] 2. Split `cmd/ca_cluster_node/main.cpp` (Requirement 3.1, 3.2, 4)
  - `run_ca_cluster_node.hpp` (declaration + `extern template`),
    `run_ca_cluster_node_impl.hpp` (body), `run_tls.cpp`, `run_plain.cpp`.
  - Stacks in an `OBJECT` library carrying `heavy_tu`; the exe target leaves
    the pool.
  - Re-measure both stack TUs and update the pool's RSS table.
  - _Requirements: 3.1, 3.2, 4.1, 4.2, 5.1_
  - Done December 14, 2026. `main.cpp` keeps option parsing and the
    transport choice and includes only `run_ca_cluster_node.hpp` (the
    template's declaration, forward-declared Types and the two `extern
    template` lines) and `rpc_peer_files.hpp` (the unseal key and the
    peer identity files it reads before choosing). The body and the
    helpers only it uses are in `run_ca_cluster_node_impl.hpp`, in
    namespace `ca_cluster_node` instead of an anonymous one, and
    `run_plain.cpp` / `run_tls.cpp` each instantiate one stack in the
    `OBJECT` library `ca_cluster_node_stacks`. The dependencies and the
    OIDC publish defines moved to an `INTERFACE` target both halves link,
    so `make_oidc_publish_store` sees the same providers in each.
  - Not pooled: the whole file was 111 s / 1.2 GiB on clang++-18 and
    90 s / 2.5 GiB on g++-14 unpooled (task 1), so neither half needs the
    pool and the pool's RSS table does not change. Locally (g++-13,
    `-O1`, Boost backend, four compiles at once) the old `main.cpp` took
    98 s; now `main.cpp` 21 s and each stack 71-72 s, in parallel.
    `--help` and the usage error are byte-identical, and
    `ca_cluster_node_test` and `ca_cluster_node_rpc_tls_test` pass.

- [x] 3. Split the service daemons (Requirement 3.2, 3.3)
  - IAM first (`iam_node/main.cpp`, 468 s), then DynamoDB, Kinesis, KMS, HSM,
    SQS and ledger, in task 1's cost order. One PR per service.
  - For each, compare the daemon's and module's stack types; share the
    instantiation in a `services/<svc>/` library where they match, and say
    in this file where they do not.
  - _Requirements: 3.2, 3.3, 3.4, 4.1, 4.2, 5.1, 5.3_
  - In progress December 12, 2026. The comparison found that wherever a
    daemon serves the CBOR wire, its host type
    (`standalone_host<cbor_wire>`: `node_host` over the Beast client and
    server of `host_transport_types<cbor_rpc_serializer>` with
    `host_node_id`) IS `service_node::kythira_node_host`, so the daemon's
    `main.cpp` and the module registrar compiled the same module stack
    twice. Each such service now has `<svc>_module_factory.hpp` and
    `<svc>_module_kythira_node.cpp` (`make_<svc>_module()`, with a
    `static_assert` that the types match), built once as the pooled
    `OBJECT` library `kythira_<svc>_module_stack` and linked by both; the
    daemon's `main.cpp` and the registrar leave the pool. One PR each:
    IAM #1160, Kinesis #1161, SNS #1162, metal #1163, SQS #1164 (SQS's
    durable stack is built only with RocksDB, so ci_full does not see
    it). Measured cold on clang++-18 (run 48925589768), daemon + registrar
    + shared stack against the old daemon / registrar:
    - IAM: 71 + 41 + 290 s, was 375 / 371 s.
    - Kinesis (`run_host.cpp`): 24 + 35 + 238 s, was 279 / 277 s.
    - SNS: 128 + 36 + 200 s, was 234 / 237 s.
    - metal: 24 + 36 + 149 s, was 187 / 177 s.
    Together about 14 minutes less clang compile work per cold build, and
    21 minutes less in the serial `heavy_tu` chain, since `main.cpp` and
    the registrars now compile beside it.
  - Not shareable, because the daemon speaks the JSON wire and the module
    the node's CBOR wire: DynamoDB, ledger and S3. Their daemons stay as
    they are; DynamoDB's in-process cluster tests are covered by task 5.
    HSM and KMS can share the same way but have no TU over 60 s, so they
    are left until a measurement says otherwise.
  - Closed December 14, 2026: every service with a daemon TU over 60 s
    either shares its stack (IAM, Kinesis, SNS, metal, SQS) or cannot
    (DynamoDB, ledger, S3). Task 8's after measurement re-checks HSM and
    KMS.

- [x] 4. Redis gateway (Requirement 3.3, 4)
  - Measure `run_cbor_*`, `run_json`, `redis_module_registrar`; share stacks
    between `redis_gateway_node` and `kythira_redis_module` where the types
    match; move cheap TUs (`config.cpp`, `main.cpp`, `iam_auth.cpp`) out of
    the pool.
  - Compile `iam_auth.cpp`, `config.cpp` and `layer_capacity_docker.cpp`
    once for both targets (the inventory's only same-define duplicates);
    `redis_gateway_node_snapshot` keeps its own copies, since its defines
    differ.
  - _Requirements: 3.3, 4.1, 4.2_
  - Done December 12, 2026, PR #1159. `run_cbor.cpp`, `run_cbor_file.cpp`,
    `run_cbor_engine.cpp` and the CBOR membership and catalog groups are
    the same types in `redis_gateway_node` and `kythira_redis_module`
    (`static_assert` in `serving_factories.hpp`), so they and
    `layer_capacity_docker.cpp` and `iam_auth.cpp` are built once, in the
    pooled `OBJECT` library `redis_gateway_shared_stacks`; the registrar's
    own copies (`redis_module_memory/file/engine.cpp`,
    `membership/catalog_group_node.cpp`) are gone. `config.cpp` and
    `main.cpp` left the pool (1.95 and 1.85 GiB on g++-13 stdexec). The
    daemon-only JSON stacks and `run_cbor_node.cpp` stay pooled in
    `redis_gateway_node_stacks`. Measured cold (run 48923125921): the
    gateway's pooled chain is 30 min on clang++-18, 33 on g++-14 and 46 on
    g++-13 stdexec; the largest member is still `run_cbor_file.cpp`
    (532 s / 5.6 GiB clang, 744 s / 14.5 GiB g++-13 stdexec), which a
    split by stack cannot make smaller since it is one stack.

- [x] 5. Heavy test TUs (Requirement 3.5)
  - `three_way_http_transport_equivalence_test`: one transport per TU in the
    same executable.
  - DynamoDB cluster tests and `redis_gateway_integration_test`: if task 1
    shows they instantiate the same stack types, put the instantiation in a
    test support library (coordinate with
    `.kiro/specs/shared-raft-instantiations/` so it is done once).
  - ctest names unchanged.
  - _Requirements: 3.5, 4.1, 5.2_
  - DynamoDB done December 12, 2026, PR #1165: the five in-process cluster
    tests all instantiated `run_cluster<memory_storage>`; it is now
    declared `extern template` in `run_cluster.hpp` and defined once in
    `run_cluster_memory.cpp` (`kythira_dynamodb_run_cluster_memory`, built
    in `services/dynamodb/tests/` so it has the tests' flags). Locally on
    clang++-18, `dynamodb_gateway_cluster_test` went from 456 s / 4.3 GiB
    to 270 s / 3.0 GiB, against 402 s once for the shared TU; the tests
    stay pooled. `three_way_http_transport_equivalence_test` and the Redis
    tests remain.
  - HTTP transports done December 14, 2026: the ten pooled Beast and
    Proxygen tests that named the canonical JSON / no-op metrics / default
    executor bundles (including `three_way_http_transport_equivalence_test`
    and `proxygen_implementation_interop_test`) each instantiated the same
    `boost_beast_client/server`, `proxygen_client/server` and
    `cpp_httplib_client/server`. Splitting the three-way test one transport
    per TU inside its executable would have helped only it; instead
    `tests/support/{http,beast,proxygen}_transport_bundles.hpp` declare
    the bundles and their client and server `extern template`, and
    `kythira_test_{httplib,beast,proxygen}_instantiations` define them once
    (Beast and Proxygen pooled). ctest names and test cases are unchanged.
    Locally on clang++-18 (`-O2`, Boost backend), `beast_server_test` went
    from 99 s to 39 s, and `beast_integration_test`,
    `beast_cross_transport_equivalence_test` and
    `http_implementation_interop_test` from 97 + 135 + 129 s to
    36 + 46 + 42 s, against 120 s once for the Beast instantiation and 38 s
    for the httplib one. The seven Beast tests that build without Proxygen
    pass locally against the shared objects. The tests stay pooled until
    task 8 measures their RSS.
  - Redis done December 14, 2026: `shared-raft-instantiations` task 4
    had moved nine Redis gateway tests onto `fabric_redis_kv` and
    `fabric_redis_txn`. Two more define the same bundles:
    `redis_gateway_integration_test` (its default build; the disk- and
    engine-store builds of the same file keep their own state machines)
    uses `fabric_redis_kv`, and `redis_script_test` uses
    `fabric_redis_txn` and the catalog bundle; both now link
    `kythira_redis_test_raft_instantiations`. Locally on clang++-18
    (`-O2`, Boost backend) the integration test went from 219 s to 137 s
    and passes; the script test needs Lua, which the sandbox lacks, so CI
    runs it. Left on purpose: `redis_gateway_snapshot_test` and
    `redis_differential_replay_test` share an MVCC bundle, a pair, where a
    library saves one copy at the price of another TU;
    `cache_http_front_end_test` (302 s) is the only user of its front end
    types. Task 5's three items are done.

- [x] 6. Slow-TU report (Requirement 2.3)
  - `scripts/report-slow-tus.py`: misses from the sccache server log joined
    with `.ninja_log`; TUs over budget to the job summary; never fails.
  - Wire it into the `sccache statistics` step of each Build & Test leg.
  - _Requirements: 2.1, 2.3_
  - Done December 14, 2026. `scripts/report-slow-tus.py` takes the last
    `.ninja_log` record of every compile edge (objects and precompiled
    headers; archives and links are not compiles), keeps those the sccache
    server log names as misses when it is given one, and lists every edge
    over 120 s (`--budget`), slowest first and named by source through
    `compile_commands.json`, in the job summary, with one warning
    annotation. It exits 0 on anything, including a missing log. It runs
    in the `sccache statistics` step of `build-and-test` (with the server
    log) and of `future-backend-compat` (which keeps none, so every slow
    edge is listed; a cache hit takes seconds). Seven fixture tests,
    `scripts/tests/test_report_slow_tus.py`, run in the lint job beside
    the other script tests. The budget is one number for every leg: the
    requirement's 120 s is defined on g++-14, so clang legs read it as a
    looser bar.

- [x] 7. Behaviour check (Requirement 5)
  - Diff `--help` of every daemon touched against `main` before the first
    split; diff `ctest -N` the same way. Record both as unchanged here.
  - _Requirements: 5.1, 5.2_
  - Done December 14, 2026: unchanged. A throwaway workflow (run
    49374062759, scratch branch `claude/project-thread-ex17yb-behaviour-check`,
    never merged) built every daemon the splits touched with
    `ci_full_defconfig` on clang++-18 at `e7581ea` (the commit before the
    first split, #1159) and at the head of this stack, and diffed their
    output. `--help` and the no-argument output (exit status included,
    version strings normalised) are identical for `ca_cluster_node`,
    `redis_gateway_node`, `iam_node`, `kinesis_gateway_node`, `sns_node`,
    `metal_node`, `sqs_node`, `hsm_node` and `kythira_node`. `ctest -N`
    lost and renamed no test; the nine names it gained (`s3_migration_*`,
    `s3_migration_test`, `s3_aws_interop_tool`, `s3_differential_tool`,
    `s3_measure_tool`) are the S3 tasks 20b-23 that landed in between.

- [x] 8. After measurement (Requirement 6)
  - Re-run task 1's workflow on the same runner class. Report the serial
    tail and Build time for clang++-18 and g++-14 x64 here and in
    `doc/TODO.md`.
  - _Requirements: 6.1, 6.2_
  - Done December 15, 2026: run 49468441016 of the same throwaway
    `tu-inventory.yml` (scratch branch
    `claude/project-thread-ex17yb-tu-after`, never merged) at `b4d2645`,
    `main` after #1194, on the same GitHub-hosted x64 runners, cold, six
    shards per leg; full report in `inventory-2026-12-15.md`.

    | Leg | TUs | Summed compile | `heavy_tu` TUs | Their summed compile (serial floor) | Largest RSS |
    |---|---|---|---|---|---|
    | clang++-18, December 11 | 1,160 | 752 min | 119 | 292 min | 5.8 GiB |
    | clang++-18, December 15 | 1,183 | 759 min | 121 | 268 min (-8%) | 6.2 GiB |
    | g++-14, December 11 | 1,162 | 706 min | 119 | 289 min | 12.5 GiB |
    | g++-14, December 15 | 1,185 | 666 min | 121 | 246 min (-15%) | 12.3 GiB |

  - The serial floor (the pooled TUs' summed compile, which the
    `heavy_tu=1` pool runs one at a time) is the serial tail measure, as
    in task 1. This workflow compiles shards on separate runners and
    links nothing, so it has no single Build step to time; CI's own
    Build steps are cache-warm and cannot compare cold cost.
  - The two runs are four days of `main` apart: 23 more TUs, mostly S3
    tasks 20b-23 and new tests. Counting only TUs over 60 s in both
    reports, the pooled ones went from 285 to 250 min on clang++-18 and
    from 280 to 228 min on g++-14; 91 TUs fell under 60 s or went away.
    Hosted runners vary a lot run to run (task 2 of
    `test-optimization-level` saw the same shard take 118-202 min), so
    single TUs move both ways: `run_cbor_file.cpp` took 1,080 s on
    clang++-18 here against 575 s on December 11.
  - Against Requirement 2's budget (120 s and 3 GiB on g++-14), 105 TUs
    over 60 s are over (64 on time, 103 on RSS), against 109; 73 of them
    are pooled, against 80. RSS, not time, is what keeps most of the
    pool: the Beast and Redis gateway stacks still need 5-12 GiB on
    g++-14 whichever file compiles them.
  - What is left for a later spec: the Redis gateway daemon's file-store
    runs (`run_cbor_file.cpp`, two copies over 350 s), the daemon module
    stacks that remain one per service (IAM, Kinesis, SNS, metal, about
    250-570 s each), the DynamoDB daemon and registrar (JSON wire, so no
    sharing with `kythira_node`), and Beast-heavy tests outside the pool
    such as `kinesis_gateway_test` (345 s).
  - Follow-up December 17, 2026 (after the spec closed): what those
    leftovers share was core's HTTPS server and mTLS client, header-only
    classes whose entry points instantiate every Beast and Asio operation
    for both stream types in each of about 77 TUs. #1238 defines
    `https::server::start`/`serve` and `mtls::client::attempt_request`/
    `open` in `kythira_https` (`src/beast_https_server.cpp`,
    `src/mtls_https_client.cpp`), so they compile once; and the DynamoDB
    test fixture's handler registration now compiles once for the 22 tests
    that use it. Local cold g++-14 -O3, before and after:

    | TU | Before | After |
    |---|---|---|
    | `tests/layer_identity_test.cpp` | 101 s | 17 s |
    | `services/kinesis/tests/kinesis_gateway_test.cpp` | 179 s | 88 s |
    | `services/sns/cmd/sns_node/main.cpp` | 184 s | 101 s |
    | `services/dynamodb/tests/dynamodb_table_keys_test.cpp` | 123 s | 72 s |
    | `services/dynamodb/tests/dynamodb_query_test.cpp` | 54 s | 19 s |
    | `services/dynamodb/tests/dynamodb_capacity_test.cpp` | 50 s | 21 s |
    | `services/dynamodb/tests/dynamodb_ttl_test.cpp` | 54 s | 33 s |

    The new shared TUs cost about 90 s (`kythira_https`) and 44 s (the
    fixture), once. What stays heavy, and why no split helps it:
    - The Redis gateway's file-store stack (`run_cbor_file.cpp`, 524 s
      here): every type in it, Raft host, gateway and cache front end, is
      parameterised by the storage, so it shares nothing with the memory
      stack; a clang trace puts 80% of it in the optimizer and code
      generation spread over thousands of functions. Splitting it into
      explicit instantiations would leave every piece pooled (11-12 GiB
      on g++-14 today), so the serial floor would not move.
    - The DynamoDB daemon and registrar (379 s and 413 s here): most of
      each is `cluster_serving<Storage, Host>`, which differs by wire.
      Moving the four wire-independent roles (segment node, front end,
      gateway relay, local node) into one shared TU was tried: the daemon
      and registrar fell to 317 s and 314 s, but the shared TU took 173 s
      and 5.1 GiB, so it needed the pool too, and the floor grew by 12 s.
      Not merged.
    - The per-service module stacks (IAM, Kinesis, SNS, metal) were
      already one compile each (task 3); `kythira_https` takes their HTTPS
      listener and outbound client out of them.
