- **EC2 follows VM exits and lost servers, and lists refused features
  as empty.** A guest that powers itself off stops its instance (or
  terminates it when `InstanceInitiatedShutdownBehavior` is
  `terminate`), a VMM failure stops it with `Server.InternalError`, and
  a server the operator declares lost terminates the instances on it
  (ec2-compatible-api task 13, third part). `ec2_node` now answers the
  describes of transit gateways, Spot requests, dedicated hosts and
  placement groups with empty lists instead of `UnsupportedOperation`,
  so tools that list before they act keep working; every call that
  would create one is still refused.
