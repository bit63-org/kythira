- **A role image enrolls with the machine's own TPM.** The boot images'
  init now also reads a role image's provisioning file, measures it into
  PCR 15 and enrolls through its boot node in raw TPM 2.0 commands:
  attestation and TLS keys made as owner-hierarchy primaries (so any
  later process makes them again from a saved 32-byte value, with no key
  file), ActivateCredential of the data layer's challenge, a quote, a
  certify and a CSR signed in the TPM. Against swtpm it enrolls, renews,
  and is cordoned when PCR 15 changes, through the data layer's own
  handlers (metal-host-lifecycle task 7a).
