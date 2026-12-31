- **Test ports are claimed across processes, not just checked free.**
  `tests/test_ports.hpp` checked a port free when a test binary started,
  but the binary bound it minutes later, so another binary could pick the
  same port in between (`proxygen_transport_test` lost two ports of one
  block this way). Each port handed out now also takes a one-byte fcntl
  lock at its offset in `$TMPDIR/kythira-test-ports.lock`, held until the
  process exits, and no other test process is given a claimed port. With
  four processes taking 15,000 ports between them, the old helper handed
  out 3,321 ports twice and the new one none.
