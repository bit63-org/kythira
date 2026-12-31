- **Metal hosts boot their last good image when the boot layer is
  down.** A host image now keeps the image it last passed with, and the
  one before, in a small partition on its first data drive. After a
  power outage it boots that copy, asks its boot node for 30 seconds
  whether it is still the right one, and if nobody answers, runs with
  the certificate it last enrolled with; its keys for that are sealed in
  the TPM to the boot's measurements, so a stolen drive gives nothing
  away. When the boot node names a new image, the host netboots it; when
  it names the previous one, the host rolls back without a download.
  The image build now includes what the copy needs, and a QEMU test
  runs the outage end to end: the host serves from its copy with the
  boot layer down, then enrolls again once it is back.
