- **Metal boot nodes drive Redfish and IPMI hosts.** A boot node builds
  each host's driver from its power settings, unsealing the BMC login with
  KMS as `KYTHIRA_METAL_BMC_UNSEAL_ARN` once per setting, and speaks to a
  Redfish BMC only when its certificate's SHA-256 is the host's pin; any
  other certificate gets no request and the step fails saying so.
  `KYTHIRA_METAL_IPMITOOL` names the ipmitool binary
  (metal-host-lifecycle task 10d).
