- **Metal records how far to trust an antikythera host.** A host whose
  helm runs in KVM guests on the host itself reports where helm keeps
  its keys. Keys in the host's TPM make the host `hosted_tpm`, and its
  quote also covers PCRs 1, 3-6 and the helm guest image's PCR 13. Keys
  in software make it `hosted_software`: it may only enroll through a
  window, and a TPM enrollment fails it. Each host's trust and the
  operator's per-host `AllowHostedSoftware` flag reach EC2 and khold
  over the metal link. Placement can then keep work that requires
  `trust: tpm` off both hosted levels (metal-host-lifecycle task 21a).
