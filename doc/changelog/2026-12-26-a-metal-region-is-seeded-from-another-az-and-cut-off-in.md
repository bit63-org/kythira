- **A metal region is seeded from another AZ and cut off, in containers.**
  The new scenario case starts a seed AZ's members with the region's own
  waiting as learners and the region's boot node apart, enrolls hosts
  with the seed's CA, moves the registry onto the region's members, has
  the hosts renew onto the region's CA until `VerifyRegionCutover` is
  ready, and then cuts the link for good and provisions on the region
  alone. The link is cut and restored at every step: the side with the
  voters' majority keeps taking writes, the other none, and nothing
  acknowledged is lost (metal-host-lifecycle task 14a-2b).
