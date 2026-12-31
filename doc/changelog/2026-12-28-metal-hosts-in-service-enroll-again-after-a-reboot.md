- **Metal hosts in service enroll again after a reboot.** A host that
  lost power and came back could not enroll, because only a host on its
  way into service was allowed to; it now enrolls again by the same
  attested path (a fresh quote and credential activation) and stays in
  its state, with a new certificate and attestation key. A quote of
  changed firmware cordons it, as at renewal. A host without a TPM that
  enrolled through an enrollment window gets another window from the
  operator and enrolls through it the same way.
