- **The metal admin API can run apart from the data layer.** A node with
  roles `gateway,front_end` and no `data` dials the data members' uplink
  with its own certificate and proposes and reads the registry over it,
  with the same client tokens, refusals and ids as beside data, and reads
  its own writes. Data members serve the registry calls only to the keys
  in `KYTHIRA_METAL_FRONT_END_KEYS` (metal-host-lifecycle task 14-1).
