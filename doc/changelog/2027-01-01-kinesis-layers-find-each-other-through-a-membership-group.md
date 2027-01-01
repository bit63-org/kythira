- **Kinesis layers find each other through a membership group, and front
  ends or gateways scale with load.** With `KINESIS_MEMBERSHIP` naming one,
  three or five data nodes, every node announces itself and its load
  there: a gateway alone routes over the live front ends and a front end
  without data over the live data nodes, so `KINESIS_FRONT_ENDS` and
  `KINESIS_DATA_NODES` become optional. `KINESIS_CAPACITY_LAYER` on the
  voters adds and removes front ends or gateways through the Docker
  quorum manager, draining a member before it goes; it starts in dry run.
  `--admin GET cluster` lists every member. Nothing changes for a cluster
  that sets neither (kinesis-independent-layers tasks 11 and 12).
