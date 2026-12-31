- **The cold-start graph knows about storage service VMs.** khold and
  S3 nodes that hull starts in a VM on a storage host are checked like
  any other component, and more: they must come back on their own, from
  hull and the service VM images in the host's last-known-good set, and
  one in the bootstrap tier is refused unless the operator opts in.
  `check_cold_start_graph.py --simulate` plays a cold start of the
  graph and says when each component serves, or which ones never do
  when a component is named `--dead`.
