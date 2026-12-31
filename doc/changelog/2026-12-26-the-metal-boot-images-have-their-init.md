- **The metal boot images have their init.** `kythira-metal-image` runs
  as PID 1 of a Kythira boot image: it extends PCR 15 with the
  provisioning file before reading it, and the discovery image then reads
  the machine from sysfs (NICs, drives with their serials, CPU, memory,
  SMBIOS serial), adds the TPM's endorsement key hash, posts the report
  to its boot node over HTTPS checked against the image's CA, retrying a
  boot node that is not ready, and powers off. It speaks TPM 2.0 directly
  over `/dev/tpmrm0`; the commands are checked byte for byte and against
  swtpm, whose EK hash matches `tpm2_createek -G ecc`
  (metal-host-lifecycle task 6b-1).
