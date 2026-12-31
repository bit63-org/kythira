- **The boot image wipes a machine on its way out.** A wipe boot's
  provisioning file now carries the wipe step, and the image's init
  then sanitizes every drive instead of enrolling: NVMe Sanitize with
  crypto erase (block erase where that is all the controller offers),
  followed through the sanitize log, and ATA Secure Erase over SG_IO
  for SATA drives, each drive that cannot be sanitized reported with
  the reason. It then clears the TPM's owner hierarchy, which retires
  the host's attestation and TLS keys while its endorsement key stays,
  and posts the report to its boot node with the one-use wipe token,
  retrying until the data layer answers (metal-host-lifecycle task
  12c).
