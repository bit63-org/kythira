- **khold keeps a node's host when its helm registers it again.** A
  khold node's metal host comes from the helm that carries its reports,
  with no change to any report format. A registration that names no
  host, rack, spine or power domain, as a helm that restarted or whose
  standby took over can send before it has the host's record back, now
  keeps the known ones in the controller's inventory and in its
  committed records. Before, the host went blank: a second node could
  then join the same host, and placement could put two members of a
  group on it.
