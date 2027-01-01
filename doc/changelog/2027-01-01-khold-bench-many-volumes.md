- **khold's loopback bench measures many volumes at once.**
  `services/khold/docker/cluster/run.sh bench` now also runs the
  queue-depth-32 rows on four volumes (`KHOLD_BENCH_VOLUMES`) that share
  the same servers, each with its own groups and initiator, and
  reports their summed IOPS and MiB/s and the worst volume's latency.
  The first rows are in `services/khold/doc/measurements.md`.
