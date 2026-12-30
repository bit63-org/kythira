- **The khold controller restores volumes from snapshots and images.** A
  new volume can now start from one of the controller's completed
  snapshots or from an image manifest; its first layout names the
  source, and the stripe groups fetch it as described for hydration. A
  fast restore stays `creating` in the EC2 API, and cannot be attached,
  until every stripe group reports its share copied; a normal restore
  attaches at once. Until a restored volume is fully copied, the
  controller refuses to snapshot or grow it and to delete the snapshot
  it reads from (khold task 28d, first part; clones come next).
