- **The metal discovery image boots, signed, from the boot node.** A
  kernel built from `allnoconfig` plus `services/metal/images/kernel/
  metal.config` and a signed UKI (`images/uki/build.sh`) make the
  discovery image, and a new Metal Module job network-boots it in QEMU
  under Secure Boot with a software TPM: it reports the VM's MAC, serial,
  drives and endorsement key hash to the boot node and powers off, and
  the same image signed with another key is refused. The first boot
  showed that systemd-stub refuses to start when iPXE has installed an
  initrd beside the UKI's own, so the provisioning file now rides as a
  systemd credential (`kythira.efi.extra.d/provisioning.cred`) and the
  iPXE build carries a patch serving it from a directory
  (metal-host-lifecycle task 6b-2).
