- **EC2 gains the cell model and routes cell calls by ID** (fleet-cells
  tasks 1 and 2, library half). `ec2_cells.hpp` defines cells: cell 0 is
  the one-cell default, which keeps every group ID, Raft directory and
  issued ID as it is today; the `regional` and `cell` role sets; which
  data groups are regional (catalog, account, network) and which a
  cell's (server, volume), with the cell carried in a cell group's index
  so cell 0's indexes do not change; a regional cell directory mapping
  granted ID ranges to cells (an ID in no range is cell 0's); and a cell's
  cache of ID blocks that keeps handing out IDs while the regional layer
  is down. `ec2_cell_routing.hpp` routes instance and volume calls from
  the regional front end to the cells their IDs belong to, splits and
  merges calls that name several cells, fans describes without IDs out
  to every cell in parallel and pages across cells, sends tags to cells
  or the regional layer by resource, and answers `Unavailable` for calls
  that need a cell that is down. The front end gains `set_router` and
  `handle_routed`, the trusted path a cell runs a routed call through
  with the caller's principal and request facts. `ec2_node` does not use
  any of it yet: its wiring follows the data layer PRs.
