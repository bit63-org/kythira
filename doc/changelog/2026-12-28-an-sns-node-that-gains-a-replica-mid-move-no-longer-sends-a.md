- **An SNS node that gains a replica mid-move no longer sends a message
  twice.** With topic groups placed apart, a data node reaches the
  groups it holds no replica of at the other data nodes, and switches to
  its own replica as soon as an evacuation makes it a voter. That
  replica could still be applying entries behind the cursor the node's
  delivery worker had just committed through the others, so the worker
  read the old cursor and delivered the message again. Its replica now
  answers only once it has applied every index the node's commits to the
  group reached, by either way, and reads through the others ask for at
  least what the replica had shown, and a replica that has not caught
  up since it started (which reads as an empty group) is not asked
  either. The move case of `sns_module_test`, which failed on arm64,
  failed this way under load here; its wait counted messages, so the
  duplicate ended it before the last message came and read as a lost
  one. It now waits for every message and names any missing or doubled.
