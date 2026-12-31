- **Strongly consistent tables across three regions.**
  `MultiRegionConsistency=STRONG` works as on AWS (task 27): a write
  returns once two regions have it, and a strongly consistent read in any
  region sees it. The table's Raft groups have voters in all three
  regions, in a second multi-raft host on each node, so no region holds a
  quorum alone and nothing is resolved afterwards. Witnesses, leaving for
  one region, shared GSIs and per-replica streams and PITR work. Tests cut
  a region off and bring it back, race conditional writes across regions
  and split groups under load; a three-region compose harness runs under
  Docker and rootless Podman.
