- **PreVote and TimeoutNow on the HTTP transports, PreVote on CoAP**
  (`.kiro/specs/http-coap-pre-vote-timeout-now/`). cpp-httplib, Beast and
  Proxygen serve `/v1/raft/request_pre_vote` and `/v1/raft/timeout_now`, and
  all three CoAP backends serve `/raft/request_pre_vote`. On these transports
  an isolated follower no longer deposes a healthy leader when it rejoins, and
  `transfer_leadership()` / `scatter()` on a multi-Raft host over HTTP now
  move leadership instead of ending `unsupported`. Election timing on HTTP and
  CoAP clusters changes accordingly: a node spends one round trip on a
  pre-vote before campaigning. See `doc/http_transport_endpoints.md`.
