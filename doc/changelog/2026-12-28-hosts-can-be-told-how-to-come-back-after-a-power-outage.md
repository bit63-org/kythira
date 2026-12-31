- **Hosts can be told how to come back after a power outage.** Metal's
  Redfish, IPMI and simulated power drivers now set and read a host's
  power-on policy: whether its BMC powers it on when mains power
  returns, and how many seconds it waits first. Redfish sets
  `PowerRestorePolicy` and, where the BMC has it, `PowerOnDelaySeconds`;
  IPMI sets `chassis policy`, which has no delay. A settings check says
  when what the BMC holds does not carry the policy out, such as a host
  that should wait 3 minutes behind a BMC that cannot wait at all. The
  simulated fleet can lose and regain mains power and brings each host
  back after its own delay (az-cold-start task 3).
