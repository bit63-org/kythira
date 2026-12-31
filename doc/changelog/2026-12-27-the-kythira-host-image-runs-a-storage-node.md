- **The Kythira host image runs a storage node.** `images/uki/build.sh
  --image host` builds the signed image a `khold` or `s3_storage` host
  boots: the node binary, the TPM key provider and `mke2fs`. Its init
  formats blank data drives with ext4, keeps drives that already have
  one (so an image upgrade keeps the data), mounts them in serial order
  and starts the node with the host's id, drives and TLS identity. The
  QEMU lifecycle job now boots this image with `khold_node` and checks
  that it answers TLS as the enrolled host (metal-host-lifecycle task
  7b-2b).
