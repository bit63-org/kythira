# khold module

khold is Kythira's block server for antikythera network volumes. Each
volume is striped over Raft stripe groups. A `general` group holds two data
replicas and one log-only witness. khold speaks hold wire version 2 to
antikythera's oar-blk initiator and runs beside antikythera's hold per volume
class, with live moves both ways, until it reaches feature and testing
parity. After that, hold is retired. The spec is
`.kiro/specs/khold-block-service/`, and this directory follows
`services/README.md`.

The module is built when `CONFIG_KHOLD=y` (`services/khold/Kconfig`), which is
off by default. `configs/ci_full_defconfig` turns it on, so ci.yml's GCC legs
build and test it. `configs/ci_no_khold_defconfig` is the module-off
configuration that `.github/workflows/khold-module.yml` checks.

## Toolchain

The module includes antikythera's `src/proto/` headers, and those use
`std::expected`. libstdc++ provides `std::expected` with GCC 13 and newer,
and with Clang 19 and newer. Kythira's Clang 18 legs and clang-tidy run over
libstdc++ 13, which hides it from that compiler. On those legs the top-level
`CMakeLists.txt` checks that `std::expected` compiles, and when it does not,
it skips the module with a status line instead of failing a strict
configure. The missing piece there is the compiler, not a package vcpkg
could supply. As a result:

- khold-module.yml builds with g++-13;
- clang-tidy does not see this module until the clang legs move to Clang
  19 or newer.

## What is here

| Path | What | Task |
|---|---|---|
| `Kconfig` | `CONFIG_KHOLD` | 1 |
| `boundary-allow.txt` | core headers the module may include beyond the public surface (none) | 1 |
| `include/kythira/khold/khold_proto.hpp` | antikythera's wire formats (hold wire v1 and v2, `VolumeLayout`, reports) and the module-level helpers on top of them: telling a hold frame's version before decoding it, and classifying a stripe group's shape | 1 |
| `cmd/khold_node/` | the daemon: `kythira_node` with the khold module only (`khold_module.hpp`, settings from `KYTHIRA_KHOLD_*`, `--help` lists them), `/healthz` and `/metrics`, SIGHUP reloads TLS; `--self-test` round-trips a hold v2 frame and a `general` volume layout | 1, 13 |
| `tests/khold_proto_vectors_test.cpp` | antikythera's test vectors reproduced byte for byte through the overlay port: replica config 4, volume layout 6, hold v2 frames 7 to 9, reports 10 and 11 | 1 |
| `include/kythira/khold/file_layer.hpp` | the files under a block store: `PosixFileLayer`, and `MemFileLayer` with a crash model (unsynced writes dropped or torn at 512-byte sectors), injected errno faults and delays per file, operation and byte range, and a space limit | 6 |
| `include/kythira/khold/block_store.hpp` | one data replica's column: a sparse `data` file and a `meta` file (two header slots with the apply mark and suspect ranges, then a CRC32C and written bit per block); writes in place, durable at `sync()`; `zero()` punches for `DISCARD`/`WRITE_ZEROES`; `check_space()` gives `no_space` before an append; I/O errors fail the store, a read's EIO is one bad block | 6 |
| `tests/khold_block_store_test.cpp`, `khold_block_store_crash_test.cpp`, `khold_block_store_fuzz_test.cpp` | the store's behaviour on both file layers; a crash at every step of seeded workloads (mid-punch included) with every untouched block intact and every touched one old, new or reported bad; mutations of the header slot | 6 |
| `include/kythira/khold/group_command.hpp` | the stripe group's log command (write, zero, hydrate, reconcile, layout): a 40-byte header, per-block CRC32C, then the payload or nothing when only a descriptor; strict decoding | 7 |
| `include/kythira/khold/stripe_group.hpp` | one group member: column geometry, admission (epoch, generation, attachment, fencing, read-only), the per-group QoS share with skew, membership steps toward a layout, the append sink into the block store, apply, read gates, suspect ranges and the reconcile plan; witnesses keep descriptors only; from task 10, a bounded payload window (region copy by `restored` entries), unreadable blocks settled from any clean copy, paced sparse rebuild a chunk at a time and a changed-region map in group snapshots | 7, 10 |
| `tests/khold_stripe_group_test.cpp`, `khold_stripe_group_raft_test.cpp` | the group on its own, then three Raft members (two data replicas and a witness) through writes, layouts, a cut follower and a new leader's reconcile | 7 |
| `tests/khold_sim/` | `khold_sim`: one stripe group under a hold v2 reference initiator with seeded crashes, cuts and lossy links, served by the real gateway function from task 9, plus drive EIO on writes and reads, slow disks, log compaction with snapshot installs, and replicas moved to a spare server (task 10); layouts the guests learn late, a compute server lost and fenced, and a full drive under overcommit (task 11); bit rot, scrubbing and unrepairable blocks (task 12); the volume moved between co-located and split layouts through a gateway-only node, reversed midway and with the gateway and leader killed while split, and replicas moved to the spare and back (task 15); per-block linearizability, at most one lease holder, converged replicas (`KYTHIRA_KHOLD_SIM_SEEDS`, `KYTHIRA_KHOLD_SIM_FIRST_SEED`) | 8 |
| `include/kythira/khold/local_group.hpp` | a stripe group as the gateway reaches it in process: `LocalGroup`, and `RaftLocalGroup` over a Raft node and its `StripeGroup` (writes, zeroes and hydrates as log commands, reads confirmed by the lease or ReadIndex and gated on uncommitted writes, the leader's reconcile after an election with peer copies of its own suspect blocks; from task 10, a failed store reports `media_error`, hands leadership over and stops campaigning, bad reads become suspect blocks answered `repairing`, a slow follower is held lagging and a slow leader hands over, rebuild is paced, and the leader carries the layout's membership out one step at a time, handing over before its own move) | 9, 10 |
| `include/kythira/khold/fail_slow.hpp` | `FailSlowDetector`: per-member durable-write latencies, a member slow once its p99 stays above `slow_factor` times its peers' median and a floor for `slow_window` | 10 |
| `tests/khold_fail_slow_test.cpp` | the detector on synthetic time: the window both ways, the floor, the factor, too few samples | 10 |
| `include/kythira/khold/controller/placement.hpp` | the controller's inventory and placement: leader budgets from capacity reports, stripe width from the volume's limits (grown until the leaders fit), members on distinct servers, racks and power domains, drives by reservation under overcommit and the 80 %/90 % watermarks | 11 |
| `include/kythira/khold/controller/controller.hpp` | `Controller`: the volume state machine (create, attach with generations, detach, grow, QoS, delete, lineage key erasure), every change proposed as a decision and acted on only once committed, layouts sent per recipient server and resent until each group reports them applied, state exported for a new leader; replacements of failed, long-lagging, lost, drained, requested and full-drive replicas, fewest in-sync replicas first and at most `max_rebuilds_per_server` per source or target, old columns held until the replacement is in sync; mirror migrations as committed states (prepare, mirror, copy with the copier's progress marks, cut-over or stop), each khold end's layout published per state, ends deleted once fenced | 11, 18 |
| `include/kythira/khold/controller/hosted_controller.hpp`, `controller_records.hpp` | `HostedController`: the controller on an EC2 volume group's leader, as core's `hosted_block_volume_backend`: every decision and server registration committed as records in khold's space of the group before anything is released, rebuilt from the records on a failed or stale commit and on a new leader; the EC2 calls mapped to the controller (512-byte blocks, classes, QoS, refusals; serving once each group has a leader, no leases). The records codec decodes strictly with `ak::wire` | 21 |
| `include/kythira/khold/controller/host_link.hpp` | `HostLink`: khold's half of metal's host link over the controller: `join` once the host's node reports, `refresh` (failure domains into placement, cordon unless `in_service`, `lost` declares the server lost), `drain` (ask once, poll `drain_progress`, refuse with no target, forced drains declare the server lost and list what is degraded), `absence` (quorum and an in-sync copy without the node) | 33 |
| `tests/khold_controller_placement_test.cpp`, `khold_controller_test.cpp` | placement's worked widths, domains, drive spread, reservations, watermarks and determinism; the controller through a fake transport: commit before acting, attach/detach completion and fencing, resends, growth, QoS, delete and erasure, export and restore, replacements, the resync window, lost-server spread, ordering, drains, full drives, operator moves | 11 |
| `tests/khold_hosted_controller_test.cpp`, `khold_controller_records_fuzz_test.cpp` | the hosted controller over an in-test group: nothing released before its commit, failed and stale commits, a new leader rebuilding, the EC2 calls and conditions; seeded mutations of the records (`KYTHIRA_KHOLD_FUZZ_ITERATIONS`) | 21 |
| `include/kythira/khold/scrub.hpp` | `ScrubScheduler`: one drive's scrub, one replica at a time, oldest full pass first, paced so every column on the drive is read within the period (14 days, planned at 70 %) | 12 |
| `tests/khold_scrub_test.cpp` | the scheduler's order and pacing, rate against the period, a group's scrub reads, lost blocks (read bad until written or zeroed, carried by rebuilds) | 12 |
| `include/kythira/khold/node/ed25519.hpp` | Ed25519 controller keys for `khold_node`: hex key files, a key ring that checks signed `VolumeLayout` frames by key id, and a signer for tests and the controller | 13 |
| `include/kythira/khold/node/file_contract.hpp` | the files `khold_node` shares with antikythera's `ak-khold` role: `LayoutInbox` takes signed layouts from `<layout dir>/<volume>.vlay` (signature, this server, this volume, newer epochs only) and `ReportOutbox` writes `proto::Report` frames to `<report dir>/<counter>.rpt` by temp file and rename | 13 |
| `tests/khold_node_files_test.cpp` | the file contract: accepted, stale, unsigned, foreign and malformed layouts, unchanged files skipped, report names and order, the counter resuming after a restart | 13 |
| `include/kythira/khold/node/peer_wire.hpp` | what khold nodes ask each other beside Raft: probes (does a member hold the group yet, seeded from which members), range copies for a leader's suspect blocks, and members' suspect ranges for the leader | 13 |
| `include/kythira/khold/node/server.hpp` | `node::Server`: a node's stripe groups on one multi_raft host, from layouts alone: replicas founded from the layout's members or joined as learners after probing the peers, reopened with suspect recovery after a restart, layouts proposed by each leader, retired members dropped, peer copies and suspect relays, group status and capacity reports, per-drive scrub | 13 |
| `tests/khold_node_server_test.cpp` | three servers on the in-process multi_raft fabric: founding, writes and reads, restart, a replacement joining as a learner while the old member retires; the peer wire's codecs; a gateway-only fourth server forwarding an initiator's parts to the leader, also after the leader dies, and members refusing gateways the layout does not name; a version 1 initiator served by translation | 13, 14 |
| `cmd/khold_testctl/` | the test clusters' controller, `ak-khold` and initiator: Ed25519 controller keys, a throwaway CA and server certificates, signed layouts per member, `load` (an initiator that writes a known pattern, reads it back and follows `REDIRECT`s, each group's parts to that group's members), `bench`, `controller` (the controller library for one volume: placement, attach, replacements, reports read the way `ak-khold` relays them; with `--metal-listen` it also serves metal's host link over `HostLink`, `metal_link.hpp`), and `metal` (metal's registry leader's join, refresh, drain and absence calls over that link) | 11, 13, 23, 33 |
| `doc/measurements.md` | measured rows (loopback so far) and what is not measured yet | 23 |
| `doc/` | operator documentation: configuration, sizing (layers, striping and `G`, thin provisioning and overcommit, capacity reports), failure handling, migration runbooks, and the hold parity table (`doc/hold-parity.md`) | 25, 26 |
| `docker/cluster/run.sh` | `khold_node` containers and `khold_testctl` on one network under Docker or rootless Podman, co-located (three members), split (data-only members and a gateway-only node) or migrate (co-located to split and back under load, the gateway and a data member killed while split) reattach (version 1 through a gateway and version 2 direct, switching on re-attach both ways) bench (measurement rows, co-located and split) controller (the controller library places the volume and replaces a server lost under load) or evacuate (metal drains a member's host through the host link under load, then a second drain with no target is refused): load, every node SIGKILLed and restarted under load, a full read-back | 13, 14, 15, 20, 23, 33 |
| `include/kythira/khold/node/tls_identity.hpp` | the antikythera server id a certificate names (`urn:antikythera:server:<id>` URI SAN) | 13 |
| `include/kythira/khold/node/hold_listener.hpp` | `HoldListener`: hold v2 (and version 1, for translation) over TLS 1.3 with a required client certificate, frames handed in order to a session sink with the peer's server id, answers written back in order, bad headers close the connection, certificates reloaded on demand | 13 |
| `include/kythira/khold/node/peer_https.hpp` | the peer wire over HTTPS (`POST /khold/v2/peer` on the hold port + 1): a pooled mutual-TLS link and the service that answers it for certificate-verified servers | 13 |
| `include/kythira/khold/forward_group.hpp` | a stripe group seen from a gateway-only node: each part forwarded to the group's leader, found through a route cache that `REDIRECT`s naming the group's data members refresh, with failover to the next data member; a write that lost an answer on the way gives up `io_suspended` (it may have applied), never `not_leader` | 14 |
| `include/kythira/khold/v1_translator.hpp` | hold wire version 1 initiators on a gateway: its own version 2 initiator session, requests split at stripe units and answered once every part has, retries for parts that say "shortly", the initiator's epoch echoed and fencing by generation | 14 |
| `include/kythira/khold/node/forward_link.hpp` | the gateway's internal hold v2 sessions (role `gateway`) to members: TLS 1.3, the member's certificate checked against the layout, pipelined parts per member, volume and epoch | 14 |
| `include/kythira/khold/node/dev_pki.hpp` | a throwaway CA and server certificates with antikythera server URIs, for tests and container runs | 13 |
| `tests/khold_hold_listener_test.cpp` | the listener: server URI parsing, ordered echo with the peer's id, version 1 frames framed by their own header, anonymous clients refused, bad headers and refused frames closing the connection, plaintext | 13 |
| `include/kythira/khold/gateway.hpp` | the gateway function: sessions and `HELLO` (who may open one per Requirement 16.2), attachment checks, per-attachment QoS, `REDIRECT`s naming only layout members, per-volume fair queueing with tenant I/O before background, an in-flight bound, and `split_at_stripe_units` | 9 |
| `include/kythira/khold/copier.hpp` | the mirror migration's copier: source chunks written to the target as `hydrate` writes (guest writes win), a progress mark over finished chunks only, retries, holes skipped, resume from a mark | 18 |
| `tests/khold_copier_test.cpp` | the copier against in-memory volumes: everything arrives, racing guest writes win, retries, holes, resume | 18 |
| `tests/khold_sim/khold_mirror_sim_test.cpp` | a mirror migration between two khold volumes under load: the controller's states per end, guests writing both ends while mirroring, the real copier, leader failover on either end mid-copy, both leaders and the controller lost at cut-over, a stop midway; linearizable over both ends and exactly one end serving at the end | 18 |
| `tests/khold_forward_group_test.cpp` | what a gateway-only node answers when it runs out of tries: `io_suspended` once a write's answer was lost, `not_leader` otherwise | 14, 15 |
| `tests/khold_gateway_test.cpp` | the gateway against scripted groups: session admission, attachment checks, redirects, QoS, fair order, bounds, splitting | 9 |

The service module number is 12 (`include/raft/service_module.hpp`).

## antikythera's wire formats

The codecs belong to antikythera. kythira gets them through the
`vcpkg-overlays/antikythera-proto` overlay port, which installs
antikythera's `src/proto/` at a pinned commit, and links them as
`antikythera::proto`. A module file includes them exactly as antikythera
does, for example `#include "proto/volume_layout.hpp"`.

A change to a wire format lands in antikythera first, with new test vectors.
The kythira pull request then moves the port's `REF` and updates
`khold_proto_vectors_test` in the same change. If the pin moves without that
test change, the test fails.

## Core pieces used

| From core | Used for |
|---|---|
| `kythira_core_headers` | the public headers: the Raft append sink, witness voters and commit predicates (tasks 3 to 5); `raft/block_volume_backend.hpp` and `raft/committed_records.hpp`, the interface the EC2 module hosts the controller through (task 21) |
| `antikythera::proto` | the wire formats above |
| `OpenSSL::Crypto` | Ed25519 in the vectors test (verifying layout and replica config signatures) |
| `cmake/kythira_test_helpers.cmake` | `add_raft_completion_test`, `kythira_scale_test_timeouts()` |

## Tests

Every module test carries the labels `khold` and `khold-module`:

```
ctest --test-dir build -L '^khold$' --output-on-failure
```

The core suites the module builds on (tasks 3 to 5) carry `khold` without
`khold-module`, because they exist even with the module off.
