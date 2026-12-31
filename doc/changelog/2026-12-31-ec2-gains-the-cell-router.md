- **EC2 gains the cell router** (fleet-cells task 5, library half).
  `ec2_cell_router.hpp` takes the capacity summaries cells publish (per
  instance family and spine: servers by free whole cores, free pages,
  reservation rate; free volume bytes), drops a cell that has not
  published for 30 s, and orders the cells that fit a launch by the
  account's instances in each, then by room weighed against recent
  reservations. A launch binds its ClientToken to a cell before asking
  it, so a retry goes back there; only a "no room" answer hands it to the
  next cell. A `cluster` placement group stays in the cell its first
  launch landed in. The cell dispatcher runs `RunInstances` and
  `CreateVolume` through it. Not used by `ec2_node` yet.
