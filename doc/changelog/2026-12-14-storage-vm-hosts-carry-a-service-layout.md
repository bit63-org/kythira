- **Storage VM hosts carry a service layout.** A storage `vm_host` may
  name the khold and S3 service VMs hull starts on its drives (service,
  drive serials, pinned CPUs, memory, storage network function, and the
  `mixed` opt-in), through `RegisterHost`, `ProvisionHost` and the new
  `UpdateHostLayout`. The layout is rendered into the host's measured
  provisioning file as hull's `service-vm` lines (task 18).
