- **The metal layers move between co-located and independent placements
  under load, tested in containers.** A new container scenario moves the
  admin API and the boot layer apart from the data layer and back, and
  hands hosts from one boot node to another, while clients keep writing.
  It checks that no acknowledged write is lost and that no host is
  powered twice for one step, under Docker and rootless Podman
  (metal-host-lifecycle task 14-2).
