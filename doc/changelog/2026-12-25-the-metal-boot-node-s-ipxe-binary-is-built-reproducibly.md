- **The metal boot node's iPXE binary is built reproducibly.**
  `services/metal/images/ipxe/build.sh` builds `snponly.efi` from a
  pinned iPXE commit trusting only Kythira's CA, with an embedded script
  that chains the boot node's `/v1/boot` and otherwise exits to firmware,
  and signs it for Secure Boot when given a key. `metal_ipxe_boot` builds
  it twice for the same bytes and network-boots it in QEMU with OVMF,
  against a boot node of Kythira's CA and one of another CA
  (metal-host-lifecycle task 6a).
