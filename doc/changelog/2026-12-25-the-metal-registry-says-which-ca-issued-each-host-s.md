- **The metal registry says which CA issued each host's certificate,**
  and `VerifyRegionCutover` lists the hosts a region would keep that do
  not yet hold its own CA's certificates, so its link is cut only once
  every one has renewed against it (registry snapshot v11;
  metal-host-lifecycle task 14a-2a). Simulated hosts renew on a schedule
  (`KYTHIRA_METAL_SIMULATED_RENEW_MS`).
