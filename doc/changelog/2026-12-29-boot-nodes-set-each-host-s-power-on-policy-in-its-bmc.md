- **Boot nodes set each host's power-on policy in its BMC.** The
  power-on order the registry works out for each host (its tier, slot
  and delay) is now written to the host's BMC by its boot node, set
  again when it changes or did not take, and read back every day, so
  the registry always shows whether a host will come back on time after
  a power loss. A boot node on its own LAN gets this work over its
  uplink like its other power steps.
