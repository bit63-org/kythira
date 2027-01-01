- **Per-cell telemetry collectors** (fleet-cells task 12, collectors).
  `docker/otel-collector/cell-collector-config.yaml` configures a stock
  OpenTelemetry Collector for one cell: everything goes to the cell's
  own backend with `kythira.cell` added, and only rollups go on to the
  regional collector (`regional-collector-config.yaml`): server
  identity removed, the servers' points aligned to a 30 s grain and
  equal series summed, so the region's series count no longer grows
  with servers; error logs go regional too, still naming their server.
  `docker-otlp-cell-rollup-tests` runs both collectors in containers
  and checks the sums.
