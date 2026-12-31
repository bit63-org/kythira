- **The S3 service VM image boots and enrolls.** `images/uki/build.sh
  --image service_vm` builds the host image's init and node as a PVH
  kernel that hull boots beside the host. The init sees its marker,
  takes the host's provisioning file from its initrd, enrolls as the
  host's S3 service VM, readies its drives and starts the node under its
  own certificate. `pcr13.py` predicts the PCR 13 to publish on the
  host's image. A new Metal Module job boots the image in QEMU on the
  software TPM its host enrolled with (metal-host-lifecycle task 7c-2).
