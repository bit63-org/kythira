- **Removed redundant/duplicate includes**: `http_transport_impl.hpp`'s own
  `#include <future>` was provably redundant (`raft/http_transport.hpp`,
  included first, already includes it unconditionally);
  `simulator_impl.hpp` had the entire `#ifdef FOLLY_FUTURES_AVAILABLE
  #include <folly/futures/Future.h> #endif` block duplicated back to back,
  plus a duplicate `#include <thread>`.
