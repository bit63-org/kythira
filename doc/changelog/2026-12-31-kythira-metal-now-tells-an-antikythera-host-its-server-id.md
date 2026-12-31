- **Metal tells an antikythera host its server ID at enrollment.** A
  TPM enrollment that begins with `"host_id": 0` is taken as the one
  antikythera host registered with the endorsement key it presents,
  and the challenge names that host. This lets one antikythera release
  image serve a whole fleet, since helm no longer needs its server ID
  baked into the image. Hosts that name their ID enroll as before;
  Kythira hosts are never looked up this way.
