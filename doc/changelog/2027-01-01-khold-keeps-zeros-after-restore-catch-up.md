- **Fixed: a restored khold volume could bring back data the guest had
  zeroed.** A replica that caught up through a group snapshot, whether a
  new one or one that had been away, came back thinking every chunk
  still had to be copied from the source. Once elected, it fetched a
  chunk again and the copy refilled, on every replica, the blocks the
  guest had zeroed after the first copy. Group snapshots now carry which
  chunks are already copied (khold task 28).
