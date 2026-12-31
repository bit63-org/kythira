- **The EC2 module can serve volume classes from khold.** The operator
  picks each class's backend with `EC2_VOLUME_BACKENDS`
  (`general=khold,provisioned=hold`; `hold` stays the default for both
  until khold reaches parity). On each volume group's leader, khold's
  controller runs beside antikythera's hold volume master over records
  the group commits in a space of its own: every decision commits before
  any layout or key leaves the leader, a failed or stale commit drops
  what was sent and rebuilds from the group, and a new leader rebuilds
  the servers, volumes and reservations and resends the layouts. khold
  volumes need no lease; they serve once each stripe group has a leader.
  The two modules meet through a new core interface
  (`raft/block_volume_backend.hpp`). `ec2_node` hosts the volume groups
  with EC2 task 13 (khold task 21).
