- **Every Raft transport works with textual and composite node ids.**
  The cpp-httplib, Boost.Beast, Proxygen, gRPC and CoAP (libcoap,
  cantcoap, libnyoci) clients and servers take a `NodeId` template
  parameter; the existing names are the `std::uint64_t` instantiation, so
  numeric clusters build and talk exactly as before. gRPC's `raft.proto`
  gains a `NodeIdValue` field beside each uint64 id at a new tag: numeric
  senders fill both, so old and new nodes interoperate during a rolling
  upgrade in either direction, and a textual id sent to a numeric server
  is refused as `INVALID_ARGUMENT`. CoAP peers can be bound to their ids
  with `coap_peer_identity_validator`, and libcoap's DTLS name check now
  runs on the peer's leaf certificate only, as the other two backends
  already did; before, a name validator refused the CA certificate and
  the handshake failed. Spec `cloud-composite-node-ids` task 6.
