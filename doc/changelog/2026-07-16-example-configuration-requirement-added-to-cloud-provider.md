- **Example-configuration requirement added to Cloud Provider Support and
  Metrics Backends.** Every entry in both `doc/TODO.md` sections —
  including the already-implemented AWS cloud-provider support, which
  doesn't yet have this — now carries an explicit requirement that its
  implementation ship with at least one example configuration file (a
  `.env.example`, sample YAML/JSON, or documented CLI-flag set) plus
  documentation showing how to configure and run it, mirroring the
  existing `docker/ca_cluster_node/ca_cluster_node.env.example`/
  `docker/ca_service/ca_service.env.example` convention. Recorded as a
  shared preamble under each section rather than duplicated per bullet,
  since it applies uniformly across every entry (present and future).
