- `include/raft/coap_conformance_types.hpp` is renamed
  `transport_conformance_types.hpp` (namespace `kythira::transport_detail`),
  since the HTTP headers now use it too; `kythira::coap_detail::conformance_types`
  remains as an alias.
