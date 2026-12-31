- **Fixed Folly CMake detection so builds actually degrade gracefully when
  Folly is absent, instead of only appearing to.** Confirmed by actually
  building with Folly hidden (`-DCMAKE_DISABLE_FIND_PACKAGE_folly=ON`, the
  same technique `scripts/verify-optional-dependency-isolation.sh` already
  uses for `stdexec`) rather than just reading the CMake logic: configure
  succeeded with only a mild warning, but the build then died deep inside
  `certificate_authority.cpp`'s `#include` chain with a `GLOG_EXPORT`
  "unknown type name" error from `glog/flags.h` — no indication anywhere
  that the real cause was `include/raft/future.hpp` wrapping Folly types
  with no `#ifdef` of its own. `certificate_authority` was gated only on
  `TARGET OpenSSL::SSL`, `examples/` was added completely unconditionally
  (confirmed all ~20 example targets transitively need Folly), and
  `tests/` was gated only on `Boost_FOUND` (confirmed the overwhelming
  majority of the 391+ registered tests transitively need it too, even
  ones nominally about the `stdexec`-only backend). All three now gated on
  `folly_FOUND` at the point each is added; a full build with Folly hidden
  now completes cleanly (exit 0) instead of failing catastrophically, with
  no regression in the normal configuration.
