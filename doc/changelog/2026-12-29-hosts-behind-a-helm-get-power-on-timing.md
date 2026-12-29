- **Hosts behind a helm get their power-on timing too.** Metal now gives
  every antikythera host whose power its helm holds the same staggered
  power-on as a host with a BMC: the boot agent sends the host's wait to
  its helm through the EC2 module, sets it again when its slot or tier
  moves, and checks it once a day. A host that should stay off after an
  outage, or wait more than an hour, is flagged, since helm cannot do
  either (az-cold-start task 2c).
