- **DynamoDB Streams no longer lose records when a restarted node gets
  a split's new group early.** A node back from a restart could receive
  a message for a group split off while it was down before its own copy
  of the old group had applied the split. It created the new group
  there and then, and its snapshot put the split's later state into
  keys the old group still wrote; the old group's replayed writes then
  found their items already present and logged no stream record. A
  host whose groups share one engine now refuses to create a replica
  from a message over a range one of its groups still covers; the old
  group creates the new one itself when it applies the split.
