- **A metal host goes from discovery to retirement in QEMU.** A new
  Metal Module job runs the real `metal_node` with every layer and a
  Secure Boot VM with a software TPM: the machine is discovered,
  registered from its report, provisioned, enrolled with its TPM, checks
  itself, joins khold, is drained, wiped (its TPM cleared, its NVMe drive
  listed for destruction since QEMU's has no Sanitize) and retired, with
  the harness as the operator of a manual host (metal-host-lifecycle
  task 15a-2).
