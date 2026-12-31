- **A metal host passes its checks only with a self-check report that
  meets its minimums.** The report lists memory, CPUs, every drive's
  health and IOMMU group, every link's speed, and the IOMMU and Secure
  Boot states. A `khold` host needs a 25 GbE storage link, a `vm_host`
  the IOMMU and Secure Boot on, and a storage `vm_host` each service VM's
  drives present, healthy and alone in their IOMMU groups, its network
  function at the service's link speed, and its CPUs and memory free
  after helm. A host that misses any fails from `checking` with every
  miss listed, and the registry keeps the report (registry snapshot
  version 6; metal-host-lifecycle task 9a).
