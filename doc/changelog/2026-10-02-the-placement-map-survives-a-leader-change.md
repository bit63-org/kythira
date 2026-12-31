- **The placement map survives a leader change.** Configuration entries now
  carry each member's placement group (string group ids only), so a node
  provisioned after bootstrap keeps its group on every replica instead of
  falling back to the default group under the next leader.
