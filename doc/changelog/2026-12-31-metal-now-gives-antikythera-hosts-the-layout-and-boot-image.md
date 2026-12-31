- **Metal now gives antikythera hosts the layout and boot image helm
  boots from.** helm expected two records that nothing in Kythira sent:
  the signed `service_vm_layout` (link record 36) that puts a storage
  host's service VMs in its next boot, and the `boot_image` assignment
  that names the hull image and, since antikythera's one image for
  every server, the model profile it boots with. Without them a host
  booted with no service VMs and kept whatever image it last had. The
  EC2 helm relay now signs both (`ServiceVmLayout`, `BootImage`), and
  metal's leader sends each antikythera host its layout and its image
  whenever either changes, before the boot that uses them. Register a
  `vm_host` image with `PutImage` `Descriptor` (antikythera's signed
  `HostImage` descriptor) and `ProfileSha256` for each release and
  model; without a descriptor metal assigns helm nothing, as before.
  EC2 also refuses an interface with 02:41:4b:4d:42:01, the MAC of a
  BlueField-2 card's mailbox function.
