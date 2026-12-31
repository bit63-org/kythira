- **A storage VM host's layout can change while it is in service.**
  `UpdateHostLayout` on an enrolled host stages the change for its next
  boot; on a host in service it drains only the service VM the change
  takes drives from, asks the others (and EC2, which posts a
  `system-reboot` event on a mixed host) whether they can do without the
  host for one reboot, sanitizes the released drives, and boots into the
  new layout. A `mixed` layout is checked against the socket topology the
  host reports at every boot (task 19a).
