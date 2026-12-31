- **Metal has an IPMI power driver.** It runs `ipmitool` over IPMI 2.0
  LAN with cipher suite 17, never 0, with the BMC password passed only in
  the child's environment, and kills a call that runs past its deadline
  (metal-host-lifecycle task 10b).
