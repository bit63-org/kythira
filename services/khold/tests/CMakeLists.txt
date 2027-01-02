# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The khold module's tests (.kiro/specs/khold-block-service/).
#
# Every module test carries `khold` and `khold-module`. `khold` alone is
# kept for core suites the module builds on (the Raft append sink, witness
# voters and commit predicates of tasks 3 to 5), which rightly exist with
# the module off; khold-module.yml asserts that no `khold-module` test
# exists in a module-off build.

include(kythira_test_helpers)
# Test targets here compile at KYTHIRA_TEST_OPTIMIZATION's level, and so
# does every directory below this one (cmake/kythira_test_optimization.cmake).
kythira_apply_test_optimization()

# Task 1: khold_node links and runs.
add_test(NAME khold_node_self_test COMMAND khold_node --self-test)
set_tests_properties(khold_node_self_test PROPERTIES
    LABELS "unit;khold;khold-module" TIMEOUT 60)

# A C++ module test: Boost.Test through add_raft_completion_test, linked to
# the module's headers.
function(kythira_khold_test test_name source_file)
    add_raft_completion_test(${test_name} ${source_file})
    target_link_libraries(${test_name} PRIVATE kythira_khold ${ARGN})
    set_target_properties(${test_name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    set_tests_properties(${test_name} PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        LABELS "unit;khold;khold-module"
        TIMEOUT 120)
endfunction()

# Task 1, Requirements 1.4 and 11.5: antikythera's test vectors (replica
# config 4, volume layout 6, hold wire v2 frames 7 to 9, reports 10 and 11)
# reproduce byte for byte through the overlay port, signed with OpenSSL.
kythira_khold_test(khold_proto_vectors_test khold_proto_vectors_test.cpp OpenSSL::Crypto)

# Task 6, Requirements 2.4, 4.1, 4.2, 4.5, 8.4, 9.3, 9.4 and 20.3: the block
# store on the in-memory file layer and on the real file system; crash
# consistency with unsynced writes dropped at every step of a seeded
# workload (KYTHIRA_KHOLD_CRASH_WORKLOADS raises the count); and seeded
# mutations of its on-disk header (KYTHIRA_KHOLD_FUZZ_ITERATIONS).
kythira_khold_test(khold_block_store_test khold_block_store_test.cpp)
kythira_khold_test(khold_block_store_crash_test khold_block_store_crash_test.cpp)
set_tests_properties(khold_block_store_crash_test PROPERTIES TIMEOUT 600)
kythira_khold_test(khold_block_store_fuzz_test khold_block_store_fuzz_test.cpp)
# Task 27c: the block store's changed-chunk bitmap and copy-on-write cut
# views, with a crash at every step of a cut workload.
kythira_khold_test(khold_block_store_cut_test khold_block_store_cut_test.cpp)
# Task 28b: the hydration bitmap (source holes hydrated from the start,
# the read and zero wait rules, completing hydrates, a bit durable only
# after its content), with a crash at every step of a hydration workload.
kythira_khold_test(khold_block_store_hydration_test khold_block_store_hydration_test.cpp)

# Task 27b, Requirement 17.1: the snapshot geometry against the stripe
# group's block mapping, the column part codec's vector, refusals and
# interleaving, and seeded mutations of parts read back from the object
# store (KYTHIRA_KHOLD_FUZZ_ITERATIONS).
kythira_khold_test(khold_snapshot_geometry_test khold_snapshot_geometry_test.cpp)
kythira_khold_test(khold_snapshot_geometry_fuzz_test khold_snapshot_geometry_fuzz_test.cpp)
# Task 27e, Requirement 17.1: one group's column upload against an
# in-memory object store: chunks stored under their digests, holes left
# out, unchanged chunks taken from the base part (checked against its
# digest), only what the store lacks sent, and every failure (bad base,
# bad frozen block, stop, a store that keeps failing) without a part.
if(TARGET kythira_khold_ak_objstore)
    kythira_khold_test(khold_column_upload_test khold_column_upload_test.cpp
        kythira_khold_ak_objstore)
    # Task 27f: the controller host's side against an in-memory store: a
    # cut's parts interleaved into a version 2 manifest (refusing missing,
    # stray and unreadable parts), and a lineage swept to what its kept
    # manifests and parts name, deleting nothing when it cannot tell.
    kythira_khold_test(khold_snapshot_host_test khold_snapshot_host_test.cpp
        kythira_khold_ak_objstore)
endif()
# Task 28c, Requirements 17.1 and 17.2: a group's column content from a
# snapshot in an in-memory object store, each chunk checked against its
# digest, runs of holes in one answer, and every refusal (images, foreign
# keys, missing or misnamed manifest, another chunk size, content past the
# volume, missing or corrupt chunks), through the node's workers.
if(TARGET kythira_khold_ak_objstore)
    kythira_khold_test(khold_hydration_source_test khold_hydration_source_test.cpp
        kythira_khold_ak_objstore)
endif()

# Task 7, Requirements 1.2, 3.1 to 3.6, 5.1, 6.1, 7.2, 8.1 to 8.4 and 12.1:
# the stripe group's command codec, geometry, admission, QoS share,
# membership steps and reconcile plan on its own, then three Raft members
# (two data replicas and a log-only witness) carrying it through the
# append sink: writes, layouts, a cut follower and a new leader's
# reconcile before it serves.
kythira_khold_test(khold_stripe_group_test khold_stripe_group_test.cpp)
# Task 27d: cut and cut_done through a stripe group's log.
kythira_khold_test(khold_stripe_group_cut_test khold_stripe_group_cut_test.cpp)
kythira_khold_test(khold_stripe_group_raft_test khold_stripe_group_raft_test.cpp)
set_tests_properties(khold_stripe_group_raft_test PROPERTIES TIMEOUT 300)

# Task 8, Requirements 20.1 and 20.2: the khold simulation. Three members
# of one stripe group with read leases on, guests issuing reads and writes through the hold-wire v2 codec, and
# seeded crashes, cuts (one-way included), lossy links and restarts; every
# block's history must be linearizable, the data replicas must converge,
# and at most one member may hold a lease. Seeds run on real time (the Raft
# core has no clock seam yet), so a failure names its seed for a rerun:
# KYTHIRA_KHOLD_SIM_SEEDS (default 200, about 2 s each) and
# KYTHIRA_KHOLD_SIM_FIRST_SEED.
#
# Real time also means CPU contention moves the outcome: three Raft
# members, their fail-slow clocks and election timers share the runner
# with whatever ctest -j starts beside them. On the full-suite arm64 leg
# the same test took 198 s to 563 s from one try to the next, and the
# fail-slow and election cases missed their windows. PROCESSORS 4 matches
# the runners' core count, so ctest starts nothing else beside it (as
# ca_cluster_node_cluster_test does) without serializing the whole suite.
kythira_khold_test(khold_sim_test khold_sim/khold_sim_test.cpp)
set_tests_properties(khold_sim_test PROPERTIES TIMEOUT 1800 PROCESSORS 4)

# Task 18, Requirements 15.3 and 15.5: a mirror migration between two
# khold volumes (two stripe groups on their own simulated networks) under
# load, with the real copier: source and target leader failover mid-copy,
# both leaders and the controller lost at cut-over, and a stop midway.
kythira_khold_test(khold_mirror_sim_test khold_sim/khold_mirror_sim_test.cpp)
set_tests_properties(khold_mirror_sim_test PROPERTIES TIMEOUT 600 PROCESSORS 4)  # real time too

# Task 20, Requirements 15.3 and 15.5: volumes moving between hold and
# khold under load, hold -> khold -> hold attached and detached and each
# way stopped midway, with both real control planes (khold's controller
# and antikythera's hold volume master, which the test drives as the
# host does), real khold groups and copier, and a modelled hold data
# path. The hold master is compiled from the sources the overlay port
# installs, as services/ec2/ does (reused when the EC2 module built it).
if(TARGET kythira_ec2_ak_hold_master)
    set(KYTHIRA_KHOLD_TEST_HOLD_MASTER kythira_ec2_ak_hold_master)
else()
    add_library(kythira_khold_test_hold_master STATIC ${ANTIKYTHERA_PROTO_HOLD_MASTER_SOURCES})
    target_link_libraries(kythira_khold_test_hold_master PUBLIC antikythera::proto)
    target_compile_features(kythira_khold_test_hold_master PUBLIC cxx_std_23)
    # antikythera's code, checked by antikythera's own tidy and fuzz legs.
    set_target_properties(kythira_khold_test_hold_master PROPERTIES CXX_CLANG_TIDY "")
    set(KYTHIRA_KHOLD_TEST_HOLD_MASTER kythira_khold_test_hold_master)
endif()
kythira_khold_test(khold_backend_migration_sim_test khold_sim/khold_backend_migration_sim_test.cpp
                   ${KYTHIRA_KHOLD_TEST_HOLD_MASTER})
set_tests_properties(khold_backend_migration_sim_test PROPERTIES TIMEOUT 900 PROCESSORS 4)

# Task 9, Requirements 11.3, 11.4, 13.1, 13.2, 14.2 and 16.4: the
# co-located gateway function against scripted local groups (who may open
# a session, attachment checks, redirects only to layout members,
# per-attachment QoS, fair queueing, the in-flight bound, splitting at
# stripe units). RaftLocalGroup, its in-process hand-off to a Raft group,
# runs under khold_sim_test, which serves every guest through it.
kythira_khold_test(khold_gateway_test khold_gateway_test.cpp)
kythira_khold_test(khold_forward_group_test khold_forward_group_test.cpp)

# Fail-slow verdicts (task 10, Requirement 9.5): percentiles, the peer
# median, the floor and the window both ways, on synthetic time.
kythira_khold_test(khold_fail_slow_test khold_fail_slow_test.cpp)

# Rebuild pacing (task 10, Requirements 10.3 and 13.2): the busy rate while
# a group serves tenant I/O, and a server budget shared by its groups.
kythira_khold_test(khold_rebuild_pacing_test khold_rebuild_pacing_test.cpp)

# Controller placement (task 11, Requirements 3.2, 4.3, 4.4, 5.3, 5.4 and
# 12.2): the design's worked widths, failure domains, drive spread,
# reservations against overcommit, watermarks and shared leader budgets.
kythira_khold_test(khold_controller_placement_test khold_controller_placement_test.cpp)

# khold_controller's volume state machine (task 11, Requirements 6.1, 6.5,
# 6.7, 18.1, 18.2): decisions committed before acting, layouts per member
# and attachment server, generations fenced only once every group reports
# the layout applied, resends on tick, growth, QoS, delete with lineage
# erasure, and a controller rebuilt from its exported state.
kythira_khold_test(khold_controller_test khold_controller_test.cpp)

# khold_controller's snapshots (task 27f, Requirements 11.1, 11.2, 11.8,
# 11.9): records committed before any op, prepare and commit over every
# group of a set, aborts confirmed by every group and retried with a new
# cut, uploads resent to the current leaders, attempts and failure, one
# cut per volume, sweeps that wait for uploads, lineage erasure, and a
# controller rebuilt mid-cut and mid-upload.
kythira_khold_test(khold_controller_snapshot_test khold_controller_snapshot_test.cpp)

# khold's half of metal's host link (task 33; metal-host-lifecycle
# Requirements 8.1-8.5, 10.1-10.7, 12.3): joins wait for the node, every
# state but in_service cordons, drains ask once and poll, refusals with no
# target, forced drains with their casualties, absence by quorum, and a
# lost host returning only once empty.
kythira_khold_test(khold_host_link_test khold_host_link_test.cpp)

# khold_controller on the EC2 module's volume groups (task 21,
# Requirements 18.1-18.3): every decision committed as records before
# anything leaves the leader, a failed or stale commit dropping what was
# sent and rebuilding from the group, a new leader rebuilding servers,
# volumes and reservations, the EC2 backend calls (512-byte blocks,
# classes, QoS, refusals), serving with no lease once each group reports a
# leader; and seeded mutations of the records a new leader decodes
# (KYTHIRA_KHOLD_FUZZ_ITERATIONS).
kythira_khold_test(khold_hosted_controller_test khold_hosted_controller_test.cpp)
# az-cold-start task 12b (Requirements 6.2, 7.1-7.5): the controller's
# recovery mode: entry from the host's link evidence or a drill, the
# replacements it holds and the operator's moves it does not, its three
# exits with the servers still silent, the lag clocks restarting at its
# end, and the hosted controller keeping it over a rebuild.
kythira_khold_test(khold_controller_recovery_test khold_controller_recovery_test.cpp)
kythira_khold_test(khold_controller_records_fuzz_test khold_controller_records_fuzz_test.cpp)

# The mirror migration's copier (task 18, Requirement 15.3): hydrate
# writes in chunks, guest writes win, progress marks, retries, holes.
kythira_khold_test(khold_copier_test khold_copier_test.cpp)

# Scrub and lost blocks (task 12, Requirement 8.4): the per-drive scrub
# scheduler's order and pacing, a group's scrub reads, and blocks recorded
# lost when no copy reads clean.
kythira_khold_test(khold_scrub_test khold_scrub_test.cpp)

# Task 13, Requirements 6.3 and 16: khold_node's file contract with
# antikythera's ak-khold role: controller keys, signed layouts taken from
# the layout directory (verified, for this server and volume, newer epochs
# only), reports written to the report directory in name order.
kythira_khold_test(khold_node_files_test khold_node_files_test.cpp OpenSSL::Crypto)

# Task 13, Requirements 2.2, 6.3 and 14.1: khold_node's group hosting.
# Three node servers on the in-process multi_raft fabric found a group
# from the controller's layouts, serve writes and reads, reopen their
# replicas after a restart, and let a replacement join as a learner while
# the member it replaces retires; snapshot cuts and uploads (tasks 27d,
# 27e); plus the peer wire's codecs.
kythira_khold_test(khold_node_server_test khold_node_server_test.cpp)
target_link_libraries(khold_node_server_test PRIVATE kythira_test_support)
# Its snapshot upload case (task 27e) needs antikythera's object store
# client, which only an OpenSSL build compiles.
if(TARGET kythira_khold_ak_objstore)
    target_link_libraries(khold_node_server_test PRIVATE kythira_khold_ak_objstore)
    target_compile_definitions(khold_node_server_test PRIVATE KYTHIRA_KHOLD_HAS_OBJSTORE=1)
endif()
set_tests_properties(khold_node_server_test PROPERTIES
    LABELS "integration;khold;khold-module" TIMEOUT 300)

# Task 13, Requirements 2.1 and 16.2: the hold v2 TLS listener. Peers
# must present a certificate naming an antikythera server; frames arrive
# in order and answers go back in order; a bad header or a refused frame
# closes the connection; plaintext (tests only) reports peer 0.
kythira_khold_test(khold_hold_listener_test khold_hold_listener_test.cpp OpenSSL::SSL OpenSSL::Crypto)

kythira_scale_test_timeouts()
