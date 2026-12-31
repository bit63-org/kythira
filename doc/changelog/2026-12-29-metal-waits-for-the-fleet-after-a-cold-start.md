- **Metal waits for the fleet after a cold start.** When the metal
  registry's leader starts and the hosts' boot nodes have not been seen
  for minutes, it enters recovery mode. Until 95 % of the hosts in
  service have checked in, or 30 minutes pass, no host fails for a
  missed deadline and no drain starts, so hosts that are still booting
  are not mistaken for dead ones. The hosts still silent at the end are
  recorded, and the steps they were in get their full time again.
  `BeginRecovery` runs a drill, `EndRecovery` ends it early, and
  `DescribeRecovery` shows where it stands.
