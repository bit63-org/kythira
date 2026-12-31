- **The network simulator throws the errors its spec names.** An address
  the topology does not know now fails with `NodeNotFoundException` rather
  than a `NoRouteException` whose message read "No route from Node not
  found to Node not found"; refused connects and an unavailable simulator
  have their own `NetworkException` subclasses; a timed `bind` really waits
  for a busy port. Closing a listener now frees its port: before, the same
  port could not be bound again for the life of the simulator. The two
  integration suites that accepted any outcome now check each one.
