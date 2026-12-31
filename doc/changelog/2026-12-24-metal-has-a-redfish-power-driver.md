- **Metal has a Redfish power driver.** It finds the BMC's one system,
  reads and sets power through the BMC's own reset action using only the
  reset types the BMC allows, sets a one-time UEFI network or disk boot,
  and reads the serial number, TPM and Secure Boot state where the BMC
  shows them. A BMC's refusal is the step's error, with the BMC's own
  message. The boot node unseals BMC logins with KMS (metal-host-lifecycle
  task 10a; the boot node wiring is task 10d).
