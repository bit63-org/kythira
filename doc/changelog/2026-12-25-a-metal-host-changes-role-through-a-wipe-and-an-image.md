- **A metal host changes role through a wipe, and an image upgrade keeps
  its data.** `ReprovisionHost` without a role asks khold and S3 whether
  they can do without the host for one reboot and keeps its data drives
  (EC2 still drains). With `Role` (and `ImageId` for the new role) every
  owning service drains, the host's certificate is revoked and its data
  drives wiped, and it boots the new role as the same host, shown until
  then as `PendingRole`; a drive the wipe could not sanitize stops it.
  `UpdateHost` no longer changes an enrolled host's role (registry
  snapshot v9; metal-host-lifecycle task 13).
