- **The OCI heartbeat policy grants only the permission the writer
  needs.** `kythira-ci-instance-hb` now limits its `use instances`
  statement to `request.permission = 'INSTANCE_UPDATE'`, the one permission
  the on-instance heartbeat writer uses beyond `read instances`. Oracle
  Support confirmed (SR 4-0004186379) that there is no supported self-only
  condition for UpdateInstance, so the compartment stays the boundary. A
  November 2 reproduction also cleared the August self-only attempt: the
  CI group's bucket failures then were the episodic Object Storage fault,
  not the policy. The narrowed policy was applied live and passed the OCI
  instance-pool bundle (run 41742136990). `policies/heartbeat.txt` records
  the reasoning.
