- **A metal boot node runs dnsmasq and fetches its images from S3.** With
  `KYTHIRA_METAL_DNSMASQ` (and `_SUBNET`), the boot node writes the
  proxyDHCP and TFTP configuration from what it serves, puts the iPXE
  binary in its TFTP root, and keeps dnsmasq running as a supervised
  child: restarted only when its configuration changes, started again
  with a growing delay if it exits, and stopped with the node. With
  `KYTHIRA_METAL_IMAGE_S3_ENDPOINT` and `_KEY_FILE`, images missing from
  the image directory are fetched from S3 with a SigV4-signed GET and kept
  only once their SHA-256 matches the image record (metal-host-lifecycle
  task 5b-2b).
