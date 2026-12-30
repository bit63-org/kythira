- **The khold controller restores volumes from snapshots and images, and
  clones volumes.** A new volume can now start from one of the
  controller's completed snapshots or from an image manifest; its first
  layout names the source, and the stripe groups fetch it as described
  for hydration. A fast restore stays `creating` in the EC2 API, and
  cannot be attached, until every stripe group reports its share copied;
  a normal restore attaches at once. Until a restored volume is fully
  copied, the controller refuses to snapshot or grow it and to delete
  the snapshot it reads from. A volume can also be cloned: the
  controller freezes the source at one moment on all of its servers,
  creates the clone with the same shape, lets each side's servers know
  about the other, and lets the source drop the frozen copy once the
  clone has everything (khold task 28d; the container scenario comes
  next).
