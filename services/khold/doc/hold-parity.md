# khold and hold: the parity table

Requirement 19 of `.kiro/specs/khold-block-service/`: every block-volume
requirement and acceptance criterion (antikythera
`.kiro/specs/block-volume-service/requirements.md`), and every hold unit,
simulation and harbor test, mapped to khold's equivalent and its status.
khold is at parity when every row is **met** or waived by Clark, every
khold test here passes in CI and in harbor, and the khold simulation has
run its nightly seed budget for 14 nights in a row without a failure.
Each khold task updates the rows it touches.

Status words:

- **met**: khold does it and the named test proves it.
- **partly**: khold does part of it; the row says what is missing.
- **open**: not built yet in khold; the row names the task or gap.
- **shared**: the same antikythera component serves both backends
  (oar-blk initiator, helm, the guest helper, controller-interface, KMS),
  so the row is met or not for both at once; listed for completeness.
- **phase 2**: snapshots, hydration from images and re-striping, which
  wait for khold tasks 27-31 (Clark, 2026-11-26).

As of 2026-12-15 (khold tasks 1-20 and 23 built; 21, 22, the hold half of
20, the hardware rows of 23 and 24's pipelining open).

Not met yet in any form: the nightly seed budget (there is no nightly
job; scheduling is Clark's call) and every harbor row.

## Block-volume requirements

| Criterion | khold equivalent | Status |
|---|---|---|
| 1.1 ordinary virtio-blk function | the same oar-blk function; khold is a backend behind `KholdVolumeBackend` (AK task 16) | shared |
| 1.2 initiator encrypts; storage sees ciphertext | khold stores and checksums opaque blocks; it never holds a key | met (by design; harbor media check open) |
| 1.3 attachable from any compute server | any server the layout attaches; co-located or through gateways | met: `khold_gateway_test`, `run.sh split` |
| 1.4 1 GiB to 16 TiB, 512 or 4 KiB blocks | `VolumeSpec` capacity and block size; both block sizes in the store | met: `khold_block_store_crash_test` (512 and 4096), `khold_controller_test` |
| 1.5 acknowledged only when on media on every in-sync replica | all-in-sync commit rule plus the store's sync before acknowledging | met: `khold_stripe_group_raft_test`, `khold_sim` |
| 1.6 per-block linearizability across failover and migration | Raft log order, read lease or ReadIndex, reads gated on uncommitted writes | met: `khold_sim` checker on every case, `khold_mirror_sim_test` |
| 2.1 bootable from a network volume | backend-neutral | shared (harbor open) |
| 2.2 hold requests until key and route | the initiator; khold's route is the layout | shared |
| 2.3 boot from a snapshot or image as soon as created | hydration from snapshots | phase 2 |
| 2.4 stop/start on another server | re-attach with a new generation | met: `khold_sim` `compute_loss_fenced`, `run.sh reattach` (harbor open) |
| 3.1 16 volumes per VM | initiator and controller-interface | shared |
| 3.2 PCIe hot-plug | helm and hull | shared |
| 3.3 cooperative detach, `busy` | helm and the guest | shared |
| 3.4 guest helper | antikythera guest helper | shared |
| 3.5 forced detach fences the attachment | generation retired in the layout; groups refuse it | met: `khold_controller_test` `attach_and_detach_follow_every_group`, `khold_sim` `compute_loss_fenced` |
| 3.6 detach complete only once requests are done or fenced | the controller completes a detach once every group reports the layout | met: `khold_controller_test` |
| 4.1 16 attachments, rw or ro | the layout carries any number of attachments; `provisioned` allows multi-attach | partly: no multi-server multi-attach simulation case |
| 4.2 one write order per block across attachments | one Raft log per group | partly: proved for one attachment's guests; add a multi-attachment `khold_sim` case |
| 4.3 read-only writes refused at the store side too | `StripeGroup` admission refuses writes from `ro` attachments | met: `khold_stripe_group_test` `admission_follows_the_applied_layout` |
| 4.4 key only to attached servers | controller `key_allowed` | met: `khold_controller_test` `growth_qos_delete_and_erasure` |
| 4.5 one attachment's detach does not disturb others | per-attachment generations | partly: no multi-attachment test |
| 4.6 multi-attach opt-in | `VolumeSpec::multi_attach`, class must allow it | met: `khold_controller_test` |
| 5.1 at least two replicas on different servers | `general` 2 data + witness, `provisioned` 3 | met: `khold_controller_placement_test` |
| 5.2 failure domains, refuse what cannot honour them | placement by server, rack and power | met: `khold_controller_placement_test` `members_land_on_distinct_servers_and_domains` |
| 5.3 AFR targets with rebuild-time assumptions | design states them; rebuild pace 200 MiB/s per replica | partly: hardware rebuild rows open (task 23) |
| 5.4 ciphertext checksum verified, repaired from in-sync replica | CRC32C per block from the initiator, checked on append and read; bad reads repaired from a clean member | met: `khold_sim` `leader_eio_read`, `bit_rot`; `khold_block_store_test` |
| 5.5 scrub every 14 days | `ScrubScheduler`, planned at 70 % of 14 days | met: `khold_scrub_test`, `khold_sim` `scrub_mends` |
| 6.1 controller sole authority over membership | layouts signed by the controller; Raft only picks the leader | met: `khold_node_files_test`, `khold_stripe_group_test` `membership_plan_adds_promotes_then_removes` |
| 6.2 epoch on every request | hold v2 header epoch; `stale_epoch` | met: `khold_gateway_test`, `khold_sim` `stale_layout` |
| 6.3 primary reads only under a lease | Raft read lease (opt-in, on for khold) or ReadIndex | met: `khold_sim` (at most one lease holder checked) |
| 6.4 generations retired and refused | admission by generation | met: `khold_sim` `compute_loss_fenced` |
| 6.5 slow secondary leaves the in-sync set | member deadline marks it lagging; writes continue | met: `khold_sim` `follower_crash`, `slow_disk_follower` |
| 6.6 dead primary replaced, requests retried | Raft election; initiator follows `REDIRECT` and retries | met: `khold_sim` `leader_crash` |
| 6.7 single failure pauses I/O at most 10 s | election 1-2 s plus lease | partly: simulated, not measured on reference hardware |
| 6.8 no in-sync replica: impaired, explicit resume | groups refuse to serve unproven blocks (`repairing`) | partly: no `EnableVolumeIO` equivalent yet |
| 6.9 partitioned compute cannot write after re-attach elsewhere | generation fencing at every group | met: `khold_sim` `compute_loss_fenced` |
| 7.1 restore the replication factor | controller replacements | met: `khold_controller_test`, `khold_sim` `follower_replaced` |
| 7.2 returning replica copies only what it missed | Raft log catch-up, or regions from the changed-region map | met: `khold_sim` `follower_returns`, `follower_rebuilt_from_a_snapshot` |
| 7.3 new replica copies allocated regions, joins once complete | sparse chunked rebuild; promotion only when caught up and clean | met: `khold_stripe_group_test`, `khold_sim` `follower_replaced` |
| 7.4 rebuild rate-limited and yields to tenant I/O | paced rebuild (200 MiB/s per group, 400 MiB/s per server); a group serving tenant I/O within 200 ms rebuilds at 50 MiB/s; background queue behind tenant I/O at the gateway | done |
| 7.5 fewest in-sync first, spread after server loss | `max_rebuilds_per_server`, fewest in-sync first | met: `khold_controller_test` `a_lost_server_rebuilds_spread_and_fewest_in_sync_first` |
| 7.6 1 TiB in an hour on reference hardware | pacing allows it (200 MiB/s is about 1.5 h per TiB; G groups rebuild in parallel) | open: hardware rows |
| 8.1 move while attached, no guest error | learner, promote, then remove | met: `khold_sim` `follower_replaced`, `leader_moved`, `*_moved_there_and_back` |
| 8.2 primary handover at most 1 s | leadership transfer before the move | partly: not measured on reference hardware |
| 8.3 move unattached | same path | met: `khold_controller_test` |
| 8.4 drain a server | `drain`, `drained` | met: `khold_controller_test` `a_drain_empties_the_server_and_keeps_replica_counts` |
| 8.5 never below the replication factor | the new replica joins before the old leaves | met: same tests |
| 8.6 local volume to network volume and back | AK volume copier; a khold end needs the mirror path | open: hold/local ends wait AK task 19 |
| 9.1 attach anywhere | as 1.3 | met |
| 9.2 change owner without a new key | controller-interface | shared |
| 9.3 key only while attached | controller `key_allowed` | met |
| 9.4 DeleteOnTermination | EC2 | shared |
| 9.5 live migration attaches before detaching | two attachments then fence | partly: no test |
| 10.1 general and provisioned classes | `general_class()`, `provisioned_class()` | met |
| 10.2 limits at initiator and server; 256 KiB units | per-attachment QoS at the gateway, per-group share, `io_units` | met: `khold_gateway_test` `io_units_count_256_kib_and_one_for_zeroes`, `attachment_qos_throttles_an_initiator_past_its_limits` |
| 10.3 grow while attached; no shrink | controller grow decision, new layout capacity | partly: no grow-under-load simulation case |
| 10.4 change class, IOPS and throughput attached | QoS change met; replica-count change through moves | partly: class change (2 to 3 replicas) not built |
| 10.5 per-volume metrics | `/metrics` per node | partly: per-volume histograms and throttle time not exported |
| 11.1-11.9 snapshots, restore, clones | khold tasks 27-31 | phase 2 |
| 12.1 per-lineage key in KMS | controller and KMS | shared |
| 12.2 keys wrapped to helm | controller and helm | shared |
| 12.3 no key material in the storage role | khold has no key paths | met (by design) |
| 12.4 delete destroys replicas; last lineage member erases the key | delete and `erase_lineage` | met: `khold_controller_test` `growth_qos_delete_and_erasure` |
| 12.5 keyed copy is a new lineage | controller-interface | shared |
| 13.1 management fabric, mutual TLS with enrolled identities | TLS 1.3 with server URI SANs | met: `khold_hold_listener_test` |
| 13.2 sessions only from members or attached servers | `admit_peer` | met: `khold_gateway_test` `hello_is_refused_to_anyone_the_layout_does_not_name` |
| 13.3 no key, plaintext or tenant identity | opaque ids only | met (by design) |
| 13.4 parsers return `std::expected`, unit tests and fuzz targets | khold's own parsers (group command, store header, peer wire) | partly: store header fuzzed; group command and peer wire have unit tests but no fuzz target yet |
| 13.5 storage segment apart from helm's link | deployment | shared |
| 13.6 control and lease traffic before storage, storage before rebuild | gateway queues tenant before background | partly: no network priority marking yet |
| 14.1-14.3 EC2 mapping | EC2 spec task 9 (volume master) and khold task 21 | open |
| 15.1 deterministic simulation with linearizability checker | `khold_sim` (real time, seeded faults) | partly: seeded, not deterministic (no Raft clock seam) |
| 15.2 codecs unit-tested and fuzzed | as 13.4 | partly |
| 15.3 harbor topology cases | khold task 22 | open |

## hold unit tests

Antikythera `tests/`. "khold:" names the equivalent test; a row with
no equivalent says why.

### `hold_master_test.cpp` (the hold volume master; khold: the controller library)

| hold test | khold equivalent | Status |
|---|---|---|
| replicas_land_in_distinct_failure_domains | `khold_controller_placement_test` members_land_on_distinct_servers_and_domains | met |
| refuses_what_cannot_honour_the_domains | same | met |
| depth_first_finds_what_greedy_misses | placement grows `G` until leaders fit; no search case | partly |
| refuses_bad_specs | `khold_controller_placement_test` placement_is_deterministic_and_validated | met |
| publishes_to_members_then_attachments | `khold_controller_test` a_volume_exists_once_its_decision_commits | met |
| attachment_rules | `khold_controller_test` attach_and_detach_follow_every_group | met |
| each_attachment_gets_the_key_on_its_own_server | `khold_controller_test` growth_qos_delete_and_erasure (key_allowed) | met |
| detach_retires_the_generation_until_fenced | `khold_controller_test` attach_and_detach_follow_every_group | met |
| resends_configs_a_member_has_not_applied | `khold_controller_test` tick_resends_until_members_report | met |
| grants_leases_to_the_current_primary_only | Raft read lease (no controller-granted lease in khold) | met: `khold_sim` lease check |
| a_lost_secondary_leaves_and_is_rebuilt | `khold_controller_test` a_failed_store_is_replaced_and_released_once_in_sync | met |
| an_initiator_alone_cannot_depose_the_primary | Raft elections only; initiators report nothing that moves leaders | met (by design) |
| a_confirmed_primary_failure_waits_out_the_lease | lease voters refuse votes within the lease | met: raft read-lease tests, `khold_sim` |
| a_silent_server_loses_its_replicas | `khold_controller_test` silence_alone_moves_nothing_and_lagging_waits_for_the_window (khold waits for `declare_lost` or the resync window instead) | met (different rule, by design 9.6) |
| no_in_sync_replica_suspends_until_enable_io | none | open: no `EnableVolumeIO` equivalent |
| a_returning_replica_resyncs_in_place | `khold_sim` follower_returns | met |
| a_replica_back_after_the_window_is_deleted | `khold_controller_test` silence_alone_moves_nothing_and_lagging_waits_for_the_window | met |
| a_reachable_replica_rejoins_after_a_pause | `khold_sim` follower_crash | met |
| fewest_in_sync_rebuilds_first | `khold_controller_test` fewest_in_sync_replicas_go_first | met |
| a_secondary_moves_without_dropping_the_count | `khold_controller_test` a_drain_empties_the_server_and_keeps_replica_counts | met |
| a_delete_is_resent_until_the_source_applied_its_removal | `khold_controller_test` replacements_survive_restore_and_abandon_gives_space_back | met |
| the_primary_hands_over_on_confirmed_demotion | `khold_sim` leader_moved | met |
| a_silent_handover_waits_for_the_lease | Raft leadership transfer forfeits the lease | met: raft read-lease tests |
| drain_empties_a_server | `khold_controller_test` a_drain_empties_the_server_and_keeps_replica_counts | met |
| a_bigger_class_adds_a_replica_through_rebuild | none | open: class change |
| a_smaller_class_drops_the_cheapest_replica | none | open: class change |
| a_copy_in_progress_goes_first | none | open |
| class_changes_it_refuses | none | open: class change |
| every_replica_is_scrubbed_within_the_interval | `khold_scrub_test` the_rate_fits_every_column_in_the_period (node-paced, not controller-scheduled) | met |
| a_refused_scrub_is_tried_again_later | node-paced scrub has no refusals | met (by design) |
| scrubs_follow_the_replica_set | `khold_scrub_test` one_replica_at_a_time_oldest_first_and_paced | met |
| a_multi_volume_cut_prepares_commits_and_uploads | snapshots | phase 2 |
| a_refusal_or_a_timeout_aborts_the_cut | snapshots | phase 2 |
| losing_the_uploader_fails_the_snapshot | snapshots | phase 2 |
| gc_sweeps_one_lineage_at_a_time_and_uploads_wait | snapshots | phase 2 |
| the_last_volume_destroys_the_lineage_key | `khold_controller_test` growth_qos_delete_and_erasure | met |
| ops_are_resent_until_their_outcome | `khold_controller_test` tick_resends_until_members_report | met |
| stale_epoch_faults_resend_the_config | `khold_sim` stale_layout | met |
| random_events_keep_the_invariants | `khold_sim` random_seeds (data path); no randomized controller model test | partly |

### `hold_node_test.cpp` (the hold daemon over TLS; khold: `khold_node`)

| hold test | khold equivalent | Status |
|---|---|---|
| serves_an_attached_initiator | `khold_node_server_test` members_found_the_group_from_layouts_and_serve_writes; `run.sh colocated` | met |
| knows_peers_only_by_their_certificate | `khold_hold_listener_test` server_ids_come_from_uri_sans, a_certificate_naming_no_server_is_refused | met |
| hangs_up_on_garbage | `khold_hold_listener_test` bad_headers_and_refused_frames_close_the_connection | met |
| replicates_to_a_member_over_tls | `run.sh` (Raft over mutual TLS between containers) | met |

### `hold_replication_test.cpp` (primary-secondary replication; khold: Raft stripe groups)

| hold test | khold equivalent | Status |
|---|---|---|
| replicates_writes_to_every_member | `khold_stripe_group_raft_test` writes_reach_both_stores_and_logs_hold_descriptors | met |
| replicates_hydrate_writes_in_order | `khold_copier_test`, `khold_mirror_sim_test` | met |
| waits_for_every_member | all-in-sync commit rule (core task 5 tests) | met |
| resends_after_a_lost_session | Raft retries; `khold_sim` lossy links | met |
| applies_writes_in_seq_order | Raft log order | met |
| refuses_writes_out_of_order | Raft log matching | met |
| fences_a_deposed_primary | Raft terms; `khold_sim` asymmetric_leader_cut | met |
| stops_taking_writes_it_cannot_replicate | `khold_stripe_group_test` store_failure_stops_every_barrier | met |
| repairs_a_bad_block_from_a_member | `khold_sim` leader_eio_read | met |
| repairs_under_leases_one_block_at_a_time | reconcile chunk by chunk | met: `khold_stripe_group_test` reconcile_goes_a_chunk_at_a_time_and_skips_unwritten_blocks |
| fails_a_read_with_no_member_to_ask | `khold_sim` checksum_unrepairable | met |
| follows_member_changes | `khold_stripe_group_raft_test` layouts_commit_through_the_log_on_every_member | met |
| reports_fill_progress | copier progress marks | met: `khold_copier_test` |
| serves_reads_only_under_a_lease | `khold_sim` (lease holder check) | met |
| reports_a_member_that_stops_acknowledging | `khold_stripe_group_test` lagging_reports_only_changes | met |
| members_report_a_silent_primary | Raft election instead | met (by design) |
| confirms_its_demotion | Raft leadership transfer | met |
| promotion_reconciles_from_the_new_primary | `khold_stripe_group_raft_test` new_leader_reconciles_before_serving | met |
| promotion_overrides_what_only_a_member_holds | Raft truncation; `khold_stripe_group_test` truncated_entries_become_suspect | met |
| rebuilds_a_new_member_from_written_regions | `khold_sim` follower_replaced | met |
| resyncs_only_what_a_returning_member_missed | `khold_stripe_group_test` a_snapshot_marks_only_regions_written_since_the_member_applied | met |
| rebuilds_in_full_past_the_resync_window | `khold_controller_test` silence_alone_moves_nothing_and_lagging_waits_for_the_window | met |
| paces_a_copy_and_resumes_it_after_a_lost_session | paced rebuild; `khold_copier_test` a_copier_started_at_a_mark_resumes_there | met |
| a_joining_member_takes_up_a_lower_stream | Raft learner catch-up | met (by design) |
| a_primary_that_joined_by_copy_numbers_above_the_members | Raft indices | met (by design) |
| scrubs_repair_every_replica | `khold_sim` scrub_mends | met |
| scrubs_report_a_block_no_one_can_mend | `khold_sim` checksum_unrepairable | met |
| scrubs_give_up_on_an_unreachable_primary | node-paced scrub on every member | met (by design) |
| scrubs_resume_their_asks_on_a_new_session | `khold_scrub_test` scrub_finds_rot_once_and_skips_what_is_known | met |
| scrubs_end_when_the_replica_leaves | scrub follows hosted replicas | partly: no test |
| primary_scrubs_wait_behind_unanswered_writes | scrub reads gated like guest reads | partly: no test |

### `hold_role_test.cpp` (the antikythera hold role; khold: `ak-khold`, AK task 17)

| hold test | khold equivalent | Status |
|---|---|---|
| inventory_names_a_hold_role_without_functions | AK `khold_role_test` | shared |
| a_verified_config_is_applied | AK `khold_role_test`; `khold_node_files_test` the_inbox_takes_only_new_verified_layouts_for_this_server | met |
| configs_that_fail_a_check_never_reach_the_server | same | met |
| verified_ops_are_answered_unsupported_for_now | not applicable: khold has no volume ops on the role | met (by design) |
| a_delete_op_removes_a_replica_that_left_the_set | `khold_node_server_test` a_replacement_joins_as_a_learner_and_the_old_member_retires | met |
| a_scrub_op_runs_on_the_server | node-paced scrub, no op | met (by design) |
| server_reports_go_up_in_order_and_once | `khold_node_files_test` reports_go_out_in_name_order_across_restarts | met |
| a_lease_grant_reaches_the_server | Raft lease, no grant | met (by design) |

### `hold_server_test.cpp` (the hold data path; khold: gateway and stripe group)

| hold test | khold equivalent | Status |
|---|---|---|
| parses_server_uris | `khold_hold_listener_test` server_ids_come_from_uri_sans | met |
| assembles_frames | `khold_hold_listener_test` frames_reach_the_sink_and_answers_come_back_in_order | met |
| limits_volumes | gateway in-flight bound | partly: no per-node volume cap |
| accepts_a_current_attachment | `khold_gateway_test` hello_from_the_attached_server_gets_the_geometry | met |
| refuses_what_the_config_does_not_allow | `khold_gateway_test` hello_is_refused_to_anyone_the_layout_does_not_name | met |
| redirects_to_the_primary | `khold_gateway_test` a_follower_redirects_only_to_a_member_of_the_group | met |
| accepts_members_as_peers | gateway `admit_peer` (gateway, copier roles) | met |
| writes_reads_and_flushes | `khold_node_server_test`, `khold_sim` | met |
| refuses_bad_requests | `khold_block_store_test` refuses_bad_requests_without_changing_anything, `khold_gateway_test` | met |
| enforces_read_only | `khold_stripe_group_test` admission_follows_the_applied_layout | met |
| group_commits_in_order | Raft | met |
| splits_batches_at_their_limits | `khold_gateway_test` split_cuts_at_stripe_units_round_robin_over_groups | met |
| hydrates_restored_volumes | `khold_block_store_test` hydrate_fills_only_unwritten_blocks | met |
| lets_read_only_attachments_hydrate | copier role (attachment 0) | met: `khold_stripe_group_test` |
| fails_reads_of_corrupt_blocks | `khold_block_store_test` corrupt_data_is_a_bad_block | met |
| applies_to_queued_requests | layout epoch checked at dispatch | met: `khold_gateway_test` |
| follows_the_epoch | `khold_gateway_test` hello_at_another_epoch_answers_stale_epoch_with_the_newer_one | met |
| suspends_io | none | open: as 6.8 |
| redirects_after_a_handover | `khold_sim` leader_moved | met |
| holds_requests_over_the_limit | `khold_gateway_test` attachment_qos_throttles_an_initiator_past_its_limits | met |
| throttles_a_full_queue | `khold_gateway_test` parts_wait_for_room_and_leave_in_fair_order | met |
| shares_between_volumes | `khold_gateway_test` fair_queue_shares_by_cost_across_volumes_and_puts_tenants_first | met |
| refuses_configs_it_cannot_apply | `khold_node_files_test` | met |
| grows_while_attached | none at the group | open: grow under load |
| survives_a_restart | `khold_node_server_test` a_restarted_member_opens_its_replica | met |
| drops_a_closed_session_s_requests | `khold_gateway_test` answers_for_a_closed_session_are_dropped | met |

### `hold_store_test.cpp` (hold's replica store; khold: `BlockStore`)

| hold test | khold equivalent | Status |
|---|---|---|
| round_trips, refuses_bad_fields, decode_is_strict | `khold_block_store_fuzz_test` header_round_trips, mutated_headers_are_refused_or_canonical | met |
| slots_pick_the_newest_valid | `khold_block_store_test` torn_header_falls_back_to_the_other_slot | met |
| layout_is_aligned | store file geometry checks in `create_open_and_refuse` | met |
| intents_round_trip | no intent log in khold (the Raft log is the intent) | met (by design) |
| creates_and_reopens | `khold_block_store_test` create_open_and_refuse | met |
| refuses_files_of_the_wrong_size | same | met |
| writes_and_reads | `khold_block_store_test` write_read_round_trip | met |
| reports_corrupt_blocks | `khold_block_store_test` corrupt_data_is_a_bad_block | met |
| refuses_bad_writes | `khold_block_store_test` refuses_bad_requests_without_changing_anything | met |
| seqs_run_at_most_a_ring_ahead_of_commit | no ring (Raft log) | met (by design) |
| reopen_waits_for_the_commit_point | `khold_block_store_test` apply_mark_persists_at_sync; `khold_stripe_group_test` restart_marks_unapplied_entries_and_restores_payloads | met |
| rewrites_writes_still_in_the_ring | Raft log replay | met (by design) |
| copies_blocks_as_another_replica_holds_them | reconcile commands | met: `khold_stripe_group_test` reconcile_rewrites_the_union_before_reads |
| rebases_onto_a_new_stream | snapshot install | met: `khold_sim` follower_rebuilt_from_a_snapshot |
| records_epochs_in_alternate_slots | header slots | met |
| tracks_changed_chunks | changed-region map | met: `khold_stripe_group_test` a_snapshot_marks_only_regions_written_since_the_member_applied |
| hydrates_restored_blocks, hydrate_writes_fill_only_unwritten_blocks | `khold_block_store_test` hydrate_fills_only_unwritten_blocks | met |
| reopens_a_hydrate_write_that_lost_its_checksums | crash test covers hydrate | partly: no named case |
| grows_in_place, grows_a_restored_volume, grows_on_a_real_filesystem | none | open: store growth |
| detects_reflinks | not needed (khold clones are phase 2) | phase 2 |
| destroys_the_directory | delete path | partly: no named store test |
| runs_on_a_real_filesystem | `khold_block_store_test` posix_files_round_trip_and_punch | met |
| at_every_step_with_sector_blocks, at_every_step_with_4k_blocks | `khold_block_store_crash_test` crash_at_every_step_512, crash_at_every_step_4096 | met |
| at_every_step_while_hydrating | crash test workloads include hydrate | partly: no separate case |
| during_create | `khold_block_store_crash_test` crash_during_create_leaves_no_store_or_an_empty_one | met |
| during_grow | none | open: store growth |
| after_the_ring_wraps, when_a_batch_wraps_onto_the_last | no ring | met (by design) |

### `hold_sim_test.cpp` (hold's simulation; khold: `khold_sim`)

| hold test | khold equivalent | Status |
|---|---|---|
| runs_without_faults | a_quiet_run_is_linearizable | met |
| survives_crashes_and_cuts | leader_crash, follower_crash, witness_crash, all_crash, asymmetric_leader_cut, random_seeds | met |
| grows_and_changes_class_under_load | none | open: grow and class change |
| grows_while_holds_crash | none | open |
| scrubs_mend_latent_errors | scrub_mends, bit_rot | met |
| fails_over_a_lost_primary | leader_crash | met |
| moves_the_primary_and_a_secondary_under_load | leader_moved, follower_replaced, *_moved_there_and_back | met |
| moves_on_many_seeds | random_seeds (moves mixed in) | met |
| drains_two_servers_under_load | server_loss (one); controller drain is unit-tested | partly: no two-server drain under load |
| moves_while_unattached | none in the simulation | partly: `khold_controller_test` only |
| guests_on_three_servers_share_a_volume | none | open: multi-attachment case |
| guests_share_a_volume_through_crashes_and_moves | none | open: multi-attachment case |
| long_sweep | `KYTHIRA_KHOLD_SIM_SEEDS` | partly: no nightly job |

### `volume_copier_test.cpp` and `network_volume_test.cpp` (antikythera initiator side)

These test antikythera's local-to-network copier and the hold v1
initiator transport, which khold uses unchanged or through AK's
`KholdVolumeBackend` (AK `khold_volume_test`, `khold_initiator_test`).
khold's own copier is tested by `khold_copier_test`. All rows: shared.

## harbor cases (block-volume Requirement 15.3)

hold's harbor cases (AK block-volume tasks 15-18) are not built yet
either; khold's are khold task 22.

| Case | khold status |
|---|---|
| boot from a network volume | open (task 22) |
| several volumes hot-plugged into one VM | open (task 22) |
| mounted volume's detach `busy`, forced detach fenced | open (task 22) |
| multi-attach from VMs on two servers | open (task 22) |
| kill of the leader and of a data member under load, no acknowledged write lost | open (task 22); containers: `run.sh` SIGKILLs every node under load |
| rebuild | open (task 22) |
| live move of the leader | open (task 22); containers: `run.sh migrate` |
| stop/start of a VM on another server | open (task 22); containers: `run.sh reattach` |
| only ciphertext on every storage node's media | open (task 22) |
