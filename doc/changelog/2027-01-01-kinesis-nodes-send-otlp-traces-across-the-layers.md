- **Kinesis nodes send OTLP traces across the layers.** Set
  `KINESIS_OTLP_ENDPOINT` to an OTLP/HTTP collector (and
  `KINESIS_OTLP_HEADERS` for a key) and every gateway, front end and data
  node records a span per call and sends it to `/v1/traces`. Calls
  between layers carry a W3C `traceparent`, so one client call shows as
  one trace from the gateway through the front end to each data node it
  touched, continuing the client's own trace when it sent one. Without
  the setting nothing is recorded. Gateways also count the calls each
  front end answered, and data nodes time their segment barriers, the
  data layer's wait on a segment node.
