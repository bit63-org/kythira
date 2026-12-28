# Migration runbooks

Every move below happens with the volume attached and the guest
writing (Requirement 15). Each is a sequence of signed layouts with
rising epochs; nodes apply a layout only if its epoch is newer, and an
initiator or gateway that sends an old epoch is told `stale_epoch` and
fetches the new layout. Tests that prove each runbook are named under
it.

## Co-located to split, and back

Moves the gateway function off the data members onto gateway-only
servers (or back), without moving any data.

1. Bring up `khold_node` with `KYTHIRA_KHOLD_ROLES=gateway` on the
   gateway servers, with certificates from the same storage CA.
2. Publish a layout with the next epoch that lists the gateways
   (`gateways`) and the same groups and members.
3. Initiators learn the new layout (helm relays it to the blk role) and
   send new requests to a gateway, which forwards each part to its
   group's leader. Members keep serving an attached initiator, so
   requests already sent to them finish there.
4. Back: a layout with the next epoch and no gateways. A gateway the
   layout no longer names stops answering for the volume, and
   initiators go to the leaders again.

The controller library has no call for this yet; the test clusters
publish the layouts with `khold_testctl layout` (`--gateway`, `--epoch`,
`--notify`); `khold_testctl load` follows the newer layout when told
`stale_epoch` or `unknown_group`.

Proved by: `khold_sim` cases `layout_colocated_to_split_and_back`,
`layout_split_reversed_midway`, `layout_split_with_node_kills`; random
`khold_sim` runs; `run.sh migrate` (eight moves under load, a gateway and
a data member killed while split).

## Moving replicas: one replica, a drained server, a lost server

- One replica: `Controller::move_replica(volume, group, server)`. The
  new replica joins as a learner, rebuilds (see
  [failures.md](failures.md#rebuilds)), is promoted once in sync and
  clean, and only then is the old one removed. A leader being moved
  hands leadership over first.
- A server (maintenance, retirement): `drain(server)`. It takes
  nothing new and every replica on it moves off, at most two rebuilds
  per server at once; `drained(server)` says when it is empty.
  `undrain(server)` cancels.
- A server that will not return: `declare_lost(server)`; its replicas
  are replaced without waiting for the resync window.
- A server that should take nothing new but keep what it holds:
  `cordon(server)`, `uncordon(server)`.

### When metal drains a host

Metal never moves data; it asks khold (`HostLink` in
`controller/host_link.hpp`, khold task 33, metal-host-lifecycle task 11).
Each host's khold node is found by its metal `host_id`.

| Metal call | khold |
|---|---|
| `join` | `pending` until the host's node is in the inventory, then `done` |
| `refresh` | rack, spine and power domain into placement; `in_service` lifts a cordon, any other state cordons, `lost` also declares the server lost |
| `drain` | proposes `drain` once; `pending` with replicas left and moving; `done` when `drained`; `refused` when a replica has no server that could take it (`drain_progress` `no_target`) |
| forced `drain` | `declare_lost`, `done` at once, `degraded` lists each group that still had a replica there |
| `absence` | `done` when every group keeps a majority and an in-sync data copy without the node; `pending` while another member catches up or rebuilds; `refused` otherwise |

A replica whose other data copy is not in sync waits (`pending`, "waiting
for another copy to catch up") rather than refusing. A lost server that
metal hands back `in_service` is cordoned until no layout or retiring
replica names it, then returns (`server_returned`). Facts arrive once per
change and are acted on once, so a drain or cordon set on khold directly
is not undone by metal's later passes.

`khold_testctl controller --metal-listen PORT` serves this link (`POST
/kythira-metal/v1/host`, mutual TLS with the storage CA, or
`--metal-plaintext 1`), and `khold_testctl metal` makes metal's calls
(`--call join|refresh|drain|absence --host ID --state STATE`, `--until
done` to poll). `docker/cluster/run.sh evacuate` drains a member's host
that way under load, and checks that a second drain with no target left
is refused.

Proved by: `khold_sim` cases `follower_replaced`, `leader_moved`,
`drive_loss`, `server_loss`, `follower_moved_there_and_back`,
`leader_moved_there_and_back`; `khold_controller_test` drains, lost
servers and moves; `khold_host_link_test` metal's calls.

## Between backends: hold to khold, khold to hold, khold to khold

A mirror migration copies the volume while the guest keeps writing to
both ends, then cuts over. The controller drives it as committed states:

1. `start_migration(spec)`: creates the khold target with the source's
   lineage, size and attachments, and marks the ends (state `prepare`).
2. `mirror`: the initiator writes to both ends; the target layout
   carries the `mirror_target` flag, so the copier (attachment 0) may
   read the source and write the target.
3. `copy`: the copier walks the source in chunks and writes each to the
   target as `hydrate` (a block a guest has written already wins),
   reporting progress with `copy_progress`; a new controller leader's
   copier resumes from the last committed mark. Holes are skipped.
4. `copy_complete` -> `cut_over`: the initiator stops writing the source,
   the target alone serves, and the source end is fenced and deleted.
5. `stop_migration` before cut-over abandons it: the source alone
   serves and the target is deleted.

While a volume migrates, attach, detach, resize and delete answer
`migrating`.

A hold end needs antikythera's hold volume master to act on the states
(`hold_end_ready`); that is antikythera task 19 and not built yet, so
today the runbook is proved khold to khold only.

Proved by: `khold_mirror_sim_test` (`mirror_migration_under_load`,
`mirror_source_failover`, `mirror_target_failover`,
`mirror_cutover_leader_change`, `mirror_stopped_midway`);
`khold_controller_test` and `khold_copier_test`.

## Between hold wire versions 1 and 2

A volume's initiator speaks one version per attachment.

- Version 1 initiators (antikythera's hold initiator) reach khold
  through a gateway, which translates: it opens its own version 2
  session, splits each request at stripe units, answers once every part
  has, and echoes the initiator's epoch.
- To switch, detach and re-attach with the other version. The new
  attachment has a higher generation, so a stale session on the old
  version is fenced (version 1 answers status 2, version 2 `fenced`).

Proved by: `run.sh reattach` (both directions, the old generation
refused at `HELLO`); `khold_node_server_test` (a version 1 initiator
served by translation).
