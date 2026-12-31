- **Metal can drain a khold server in a test cluster.** `khold_testctl
  controller --metal-listen` serves metal's host link over mutual TLS,
  and `khold_testctl metal` plays metal's side. The new `evacuate`
  container scenario (Docker and rootless Podman) drains a member's host
  under load with every block read back, then has a second drain, with
  no server left to take its replicas, refused and cancelled (khold task
  33).
