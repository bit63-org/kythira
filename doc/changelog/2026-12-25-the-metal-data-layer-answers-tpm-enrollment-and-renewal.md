- **The metal data layer answers TPM enrollment and renewal.** Begin
  builds a booted host's PCR policy from the registry (its image's
  PCR 11, its pinned firmware PCRs, the provisioning file served this
  boot), commits the credential session and answers the challenge;
  finish checks the evidence against that session, has the CA sign and
  moves the host to `checking` with the serial, the firmware PCRs and
  the attestation key, which the record now keeps for renewals. A quote
  of an unexpected boot fails the host with every mismatched PCR named,
  and at renewal cordons a host in service (registry snapshot v10;
  metal-host-lifecycle task 8b-1). Hosts reach it through their boot
  node's `POST /v1/enroll/begin` and `/finish`, relayed over the uplink
  from a boot node apart, and a data member issues the certificates with
  the hosts' CA key in `KYTHIRA_METAL_HOST_CA_KEY` (task 8b-2). An
  enrolled host renews on the data members' uplink listener under its
  current certificate (task 8b-3), and simulated hosts enroll through it
  with TPMs their serials seed (`kythira-metal simulated-ek-hash`, task
  8b-4).
