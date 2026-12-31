- **Metal powers antikythera hosts through helm.** The `helm` power
  driver asks the EC2 module's helm relay (`KYTHIRA_METAL_HELM_RELAY`)
  to power a host on, off or cycle it, once per step, and a step fails
  with helm's own answer when helm refuses (VMs still running, or a
  BlueField card that powers its host on only through Redfish). Drives a
  layout change releases are now sanitized through hull, one
  `SERVICE_VM` sanitize per service VM, and the step finishes on hull's
  per-drive results; the leader runs that step at last. Nothing answers
  the relay until the EC2 module hosts its data layer
  (metal-host-lifecycle task 16c-1).
