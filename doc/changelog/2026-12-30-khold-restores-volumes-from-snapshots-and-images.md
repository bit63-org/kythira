- **khold restores volumes from snapshots and images.** A volume made
  from a snapshot or image can be used at once: a read of something not
  yet copied waits while the leader fetches that piece from the object
  store and checks it, and a background copy fills in the rest at the
  volume's pace. Writes never wait, and a write always wins over the
  copy. A clone of a volume reads what the volume held at the clone's
  moment from the volume's own servers, while the volume goes on being
  written. Images are left to the attaching server to fill, as with hold,
  since khold cannot re-encrypt them (khold task 28c; the node's store
  settings and the controller's side come next).
