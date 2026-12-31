- **A role image checks itself before it serves.** After enrolling, the
  boot image's init reads what the machine is (memory, CPUs, each drive's
  health from its NVMe health log or SATA SMART status, IOMMU groups,
  link speeds, Secure Boot and the NUMA topology), signs the report in
  the TPM with the key it just enrolled and posts it to its boot node.
  It learns which checks step to sign for from the data layer, which
  now names the current step when a verified report names another
  (metal-host-lifecycle task 7b-1).
