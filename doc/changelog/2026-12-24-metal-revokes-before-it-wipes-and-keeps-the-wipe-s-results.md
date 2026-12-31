- **Metal revokes before it wipes, and keeps the wipe's results.** The
  move into `wiping` or `lost` revokes the host's certificate first. The
  wipe image reports per drive with a one-use token from its
  provisioning file; a drive that would not sanitize is listed for
  physical destruction and the host still retires, and a TPM left
  uncleared fails the wipe. `DescribeHosts` shows the wipe, the revoked
  serials and `MediaWiped` (metal-host-lifecycle task 12a).
