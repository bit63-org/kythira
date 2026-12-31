- **Unrelated, found and fixed along the way: silent corruption in the
  repo-root `vcpkg_installed/x64-linux` dependency cache.** Three
  `boost/intrusive` headers had stray characters inserted into macro
  definitions (e.g. `template< class (TYPE)>` instead of `template< class
  TYPE>`), breaking any target pulling in Folly's futures headers. Fixed via
  a full `vcpkg install` reinstall from the manifest after moving the
  corrupted directory aside (binary-cache-backed, seconds not minutes).
  That reinstall doesn't manage the manually-built `libPocoDNSSD.a`/
  `libPocoDNSSDAvahi.a` archives (DNSSD isn't a vcpkg feature; see
  README.md's ARM-support section), so those were lost along with the
  corrupted directory — handled correctly by the project's existing
  `POCO_DNSSD_FOUND=FALSE` graceful-degradation path once `build-clang` was
  reconfigured, same as any host without those archives.
