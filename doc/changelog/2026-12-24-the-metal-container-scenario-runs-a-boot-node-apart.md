- **The metal container scenario runs a boot node apart.** A new case
  (compose-boot.yml) runs three data members and a boot-only node under
  Docker and rootless Podman. The boot node drives two hosts to service
  over the mutual-TLS boot uplink through a data member killed on the
  way, runs dnsmasq, and with the whole data layer stopped starts again
  from its sealed last copy. Simulated hosts on a data member without the
  boot role now play the hosts' side for a boot node elsewhere
  (metal-host-lifecycle task 5b-2c).
