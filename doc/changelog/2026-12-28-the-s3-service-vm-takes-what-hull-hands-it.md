- **The S3 service VM takes what hull hands it.** The service VM init
  reads antikythera's binary AKPV v3 frame from its initrd (the host's
  server id and service VM layout, as hull-init measured it), enrolls
  through the boot node its image's command line names
  (`build.sh --image service_vm --boot-url`), and while its node runs
  sends hull one byte every 5 s on vsock port 2051, which hull fences
  it without. The QEMU check hands it a real frame and counts the
  beats (metal-host-lifecycle task 7c-3).
