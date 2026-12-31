- **khold replicas can track which parts of a restored volume are in
  place.** A replica of a volume made from a snapshot or image now keeps
  a durable record of which of its chunks already hold the source's
  data, written only after that data itself is safely on disk, so a
  crash can never leave a chunk marked as restored without its blocks.
  It also answers which chunks a read or a discard must wait for, and
  how far restoration has got. Nothing fetches yet; that comes next
  (khold task 28b).
