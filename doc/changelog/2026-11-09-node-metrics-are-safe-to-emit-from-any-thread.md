- **Node metrics are safe to emit from any thread.** `node<Types>` built
  metrics from several threads at once, some without its mutex, which
  could mix dimensions between metrics or crash a back-end. It now holds
  its metrics through `serialized_metrics`, which gives each thread its
  own pending metric; `noop_metrics` is unchanged.
