- **Metrics Backends: cloud-vendor entries scoped down to config-only, plus
  a testing-tier requirement for every entry.** The five cloud-vendor
  monitoring entries (AWS CloudWatch, Azure Monitor, GCP Cloud Monitoring,
  OCI Monitoring, Alibaba Cloud CloudMonitor) are no longer scoped as
  bespoke `kythira::metrics` SDK implementations — the intention is now
  example monitoring *configuration* (e.g. an OpenTelemetry Collector
  exporter config, or the vendor's own native agent config) routing
  Kythira's telemetry to that vendor, plus documentation, since an
  OpenTelemetry Collector (or the vendor's own agent) already does that
  integration work well and re-implementing it five times inside Kythira
  would just duplicate it while tying Kythira to five vendor SDKs. The
  self-hosted agents (Prometheus, Telegraf, VictoriaMetrics, NetData)
  remain full `kythira::metrics` implementations, since nothing else
  speaks their wire protocol on Kythira's behalf. Every entry (both kinds)
  now also requires two tests: a Docker-based test against a
  self-provisioned instance of the agent/aggregator (or a local emulator
  like LocalStack for vendor APIs that have one, or a config-syntax-only
  check where no emulator exists), mirroring the existing `docker_chaos`
  scenario-test convention and enabled by default; and, where a real
  vendor-managed service exists, a second test against the actual cloud
  service — validating the example config's routing mechanism for the
  cloud-vendor entries, since there's no Kythira-side SDK call to test
  directly — following the existing `ci-real-cloud-tests` opt-in toggle
  pattern and disabled by default (real credentials, real cost). Purely a
  documentation/requirements addition — no test code or example configs
  added yet.
