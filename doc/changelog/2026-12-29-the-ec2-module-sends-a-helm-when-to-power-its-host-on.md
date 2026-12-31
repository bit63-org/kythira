- **The EC2 module sends a helm when to power its host on.** Metal can
  now give a server's helm its power-on timing (tier, slot, delays and
  jitter) through the EC2 module's helm relay. The module signs it as
  antikythera's `power_policy` record and sends it whenever the helm
  connects; helm keeps the newest one and uses it the next time power
  comes back, with no controller up. Sending the same timing again
  changes nothing (az-cold-start task 2c).
