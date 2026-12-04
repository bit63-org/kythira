# Requirements Document — Split the Heaviest Translation Units

## Introduction

This spec shortens the serial tail of every CI build by splitting the
translation units that sit in the `heavy_tu` Ninja job pool, so that no
single file needs a whole runner's memory and most of them can leave the pool.

It comes out of the precompiled-header analysis of December 4, 2026
(thread "Assess precompiled headers for Kythira"), which found that a PCH is
a small lever here and named this as one of three bigger ones. The numbers
below are from that analysis.

### Why the tail matters

On `main` run 47291160500 (December 3, 2026, bit63 runners):

| Leg | Build | 90% of compiles done at | Tail after that |
|---|---|---|---|
| `Build & Test (clang++-18, x64)` | 56 min | 22 min | 34 min |
| `Build & Test (g++-14, x64)` | 149 min | 27 min | 122 min |
| `Build & Test (g++-13, x64)` | 120 min | n/a | n/a |

Each leg ran 1,068 compiles and about 88% were sccache hits (clang: 130
misses at 58 s each; g++-14: 157 misses at 77 s each). The first 90% of
compiles finish in under half an hour. The rest of the build is mostly the
`heavy_tu=1` pool compiling its members one at a time: the largest gaps
between consecutive Ninja lines are 4-8 minutes each, on
`run_cbor_file.cpp`, `redis_module_registrar.cpp`, the DynamoDB, Kinesis
and IAM node mains and the DynamoDB cluster tests.

The pool exists for a good reason (the top-level `CMakeLists.txt` comment
above `set_property(GLOBAL APPEND PROPERTY JOB_POOLS heavy_tu=1)` records
the out-of-memory runner losses that led to it). This spec does not remove
the pool. It makes its members smaller, so fewer of them need it.

### Measured cost of single files (clang++-18, -O3, Folly, tikhov, December 4)

| Translation unit | Total s | Backend s | Header parse s | Peak RSS |
|---|---|---|---|---|
| `services/iam/cmd/iam_node/main.cpp` | 468 | 351 | 32 | 2.9 GB |
| `services/redis/tests/redis_gateway_integration_test.cpp` | 231 | 180 | 22 | |
| `tests/three_way_http_transport_equivalence_test.cpp` | 193 | 127 | 28 | |
| `cmd/ca_cluster_node/main.cpp` | 184 | 142 | 22 | |

These are backend-bound: the optimiser and code generator spend their time
on the template stacks the file instantiates, not on the file's own lines.
`iam_node/main.cpp` is 267 lines. `run_cbor_file.cpp` is 18.

### What already works in this tree

Splitting by instantiation has been done before here, each time with a
measured gain:

- `cmd/chaos_node/run_node_*.cpp`: one `run_node<Bundle>` explicit
  instantiation per file, declared `extern template` in `run_node.hpp`.
- `services/redis/cmd/redis_gateway_node/run_cbor_*.cpp` and `run_json.cpp`:
  one serving stack per file.
- `tests/bench_rows/*.cpp`: the two multi-Raft benchmark TUs split one
  transport/serializer pair per file in September 2026, falling from 6,285
  and 6,032 MiB to 2,570 and 2,557 MiB under Folly.
- `src/grpc_transport_impl.cpp`: `template class grpc_client<...>` once for
  every user.

## Glossary

- **heavy TU**: a translation unit in the `heavy_tu` pool, or any
  translation unit that measures over the budget in Requirement 2.
- **stack instantiation**: the code a TU generates by instantiating a
  `multi_raft<...>` or `node<...>` over a concrete transport, serializer and
  state machine, together with the transport's server and client and the
  service module on top. This is what the expensive files have in common.
- **serial tail**: the time from the moment 90% of a leg's compile edges
  have finished to the end of its Build step.
- **cold build**: a build with the compiler cache disabled, so every TU
  compiles. The only fair way to compare TU costs.

## Requirements

### Requirement 1: Inventory before splitting

**User Story:** As the maintainer, I want every heavy TU measured on the
compilers CI uses, so the work goes to the files that cost the most and the
result can be checked against a baseline.

#### Acceptance Criteria

1. A cold build of `main` with `configs/ci_full_defconfig` SHALL record, for
   every `heavy_tu` member and every other TU taking more than 60 s, its wall
   time and peak RSS on clang++-18 and g++-14, x64, on the Folly backend, and
   peak RSS on the stdexec backend (which multiplies RSS by 1.9-3.4x).
2. The measurement SHALL come from `.ninja_log` for time and from
   `/usr/bin/time -v` or `scripts/sample-build-memory.sh` for RSS, and
   SHALL list which stack instantiations each TU contains.
3. The table SHALL be committed to this spec's `design.md` and SHALL name the
   commit and runner it was measured on.

### Requirement 2: A per-TU budget

**User Story:** As the maintainer, I want an explicit size budget for one
translation unit, so a file that grows past it is noticed instead of
quietly becoming the new tail.

#### Acceptance Criteria

1. The budget SHALL be 120 s of cold compile on g++-14 x64 on a bit63
   runner, and 3 GiB peak RSS on the Folly backend.
2. Every TU this spec splits SHALL come out under the budget, or the design
   SHALL say why it cannot (for example, one stack instantiation that alone
   exceeds it).
3. A report step in CI SHALL list every TU that compiled (a cache miss) and
   took longer than the budget, with its time, in the job summary. It SHALL
   warn, not fail, because miss timings vary with runner load.

### Requirement 3: Split by stack instantiation

**User Story:** As the maintainer, I want each expensive stack instantiation
compiled once, in its own TU, so the cost is spread over parallel compiles
instead of piled into one.

#### Acceptance Criteria

1. A TU that instantiates more than one stack (for example
   `ca_cluster_node/main.cpp`, which instantiates `run_ca_cluster_node` for
   both `ca_cluster_raft_types_tls` and `ca_cluster_raft_types_plain`) SHALL
   be split so that each stack is instantiated in a separate TU, with
   `extern template` declarations in a shared header, following
   `cmd/chaos_node/run_node.hpp`.
2. A daemon `main.cpp` SHALL keep option parsing and process setup apart
   from the stack instantiation, so that a change to the command line does
   not recompile the stack, and the stack TU does not parse the CLI code.
3. Where a service's daemon (`<service>_node`) and its `kythira_node`
   module (`kythira_<service>_module`) instantiate the same stack types, that
   instantiation SHALL be compiled once into a library both link, rather than
   once in each.
4. Splitting SHALL NOT add runtime indirection on a per-request path. A
   factory call at startup, as in `serving_factory_for`, is fine.
5. A test executable SHALL keep its ctest name and its test cases. A test
   file MAY become several TUs linked into the same executable, but only when
   the stack instantiations move with them (splitting test cases that all
   instantiate the same stack into several files makes the build slower, not
   faster).

### Requirement 4: Re-derive pool membership from measurement

**User Story:** As the maintainer, I want a TU to leave `heavy_tu` only when
measurement says it fits, so the out-of-memory runner losses the pool fixed
do not come back.

#### Acceptance Criteria

1. A split TU SHALL leave the pool only if its stdexec-backend RSS is under
   the threshold the top-level `CMakeLists.txt` pool comment uses.
2. The per-TU RSS table in that comment SHALL be updated with the new
   numbers in the same commit that changes pool membership.
3. The pool size SHALL stay 1 unless a separate measurement shows two
   members fit together on a 16 GiB runner with headroom.

### Requirement 5: Behaviour does not change

**User Story:** As a user of the binaries, I want the split to be invisible.

#### Acceptance Criteria

1. Every binary SHALL accept the same options and produce the same output.
2. The set of ctest names SHALL be unchanged, so the retry allowlist and
   test reports keep matching.
3. The Kconfig switches that gate a stack SHALL gate the new TUs the same
   way; `config-variants`, `no-folly` and `future-backend-compat` SHALL stay
   green.

### Requirement 6: Measure the result

**User Story:** As the maintainer, I want to know what the split bought.

#### Acceptance Criteria

1. After the splits land, the cold build of Requirement 1 SHALL be repeated
   on the same runner class and the serial tail and total Build time
   reported for clang++-18 x64 and g++-14 x64.
2. The result SHALL be recorded in `tasks.md` and in `doc/TODO.md`.
