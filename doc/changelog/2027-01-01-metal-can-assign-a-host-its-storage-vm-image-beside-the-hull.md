- **Metal can assign a host its storage VM image beside the hull.** A
  `vm_host` image record may now name the signed descriptor of the
  storage VM image its antikythera release ships with the hull
  (`PutImage` `StorageVmDescriptor`, shown by `DescribeImages`), and
  metal sends it to the host's helm as a second boot image assignment,
  so a storage VM boots an image metal chose rather than one baked into
  the helm disk. Registry snapshots move to version 20; older
  snapshots still restore.
