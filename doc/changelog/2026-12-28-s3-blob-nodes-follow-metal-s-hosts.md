- **S3 blob nodes follow metal's hosts.** A blob node in the placement
  map now carries its metal host, its power domain and a cordon. A host
  runs at most one blob node, and copies spread across power domains
  before racks. A cordoned node takes no new chunks but keeps serving
  what it holds, and a cordon applies at once, even during a move. S3's
  half of metal's host link adds a host's node to the pool when metal
  puts it in service, cordons it when the host leaves service, drains it
  by the background move (refused when the pool would be too small,
  unless forced), and answers whether the host may be away for a reboot.
  Maps without these fields encode as before (s3-compatible-storage task
  24a).
