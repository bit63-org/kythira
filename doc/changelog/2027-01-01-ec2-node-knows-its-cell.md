- **ec2_node knows its cell** (fleet-cells tasks 1 and 2, wiring part
  1). `EC2_CELL_ID` names the node's cell, and the admin call
  `RegisterServer` then refuses a server of another cell with 409
  `WrongCell`, so a server is only ever managed by its own cell. Without
  it nothing changes: cell 0 manages every server. `KYTHIRA_EC2_ROLES`
  is read too, but only `regional,cell` (the default) is accepted for
  now; a regional-only or cell-only node waits for the cells' internal
  listener.
