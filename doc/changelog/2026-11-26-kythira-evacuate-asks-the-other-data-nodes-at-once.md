- **`KYTHIRA.EVACUATE` asks the other data nodes at once.** START,
  STATUS and CANCEL used to ask them one after another, and a peer that
  does not answer costs a whole forward deadline. A joining node, a
  restarting one and the evacuee are often silent together, so START
  could take three deadlines: past the deadline of a gateway without
  data that relayed it, which then sent the same START to the next data
  node, and past the admin's client. A gateway now waits three forward
  deadlines for a relayed `KYTHIRA.EVACUATE`.
