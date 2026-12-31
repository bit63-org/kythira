- **Metal hosts boot on a real test network.** A new Metal Module job
  boots QEMU machines on a bridge in a network namespace. A router's
  dnsmasq gives out the addresses. The boot node's own dnsmasq answers
  only proxyDHCP and serves iPXE over TFTP. A storage host and a
  diskless host boot side by side and each goes from discovery to
  retirement. The diskless host joins EC2, drains from it, and its wipe
  clears only the TPM. Metal images now turn on the Intel IOMMU by
  default, which a VM host's self-checks need (metal-host-lifecycle
  task 15b).
