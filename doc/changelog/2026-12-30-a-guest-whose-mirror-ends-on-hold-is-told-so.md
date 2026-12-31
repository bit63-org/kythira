- **A guest whose mirror ends on hold is told so.** The initiator learns
  that a mirror is over from the khold end's layout that drops its
  mirror flag; at a stop of a move to khold, or a cut-over of a move to
  hold, that layout also drops the attachment, and the controller sent
  it to members only. The guest kept writing to both ends, one of which
  now fenced it, and its I/O hung. A migration now commits the
  attachments it started with, and their servers hear every khold end's
  layout until it ends.
