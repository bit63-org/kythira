- **Storage hosts move between bare metal and service VMs.** A
  bare-metal khold or S3 host can become a VM host whose service VM owns
  its drives, and go back, by draining it, changing its role and layout,
  and reprovisioning; tested over simulated services and in the
  container scenario under Docker and rootless Podman. The cold-start
  graph lists khold and S3 service VMs as planned tier-1 components
  (task 20, metal's side).
