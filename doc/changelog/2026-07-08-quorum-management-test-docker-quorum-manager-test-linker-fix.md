- **`quorum_management_test`/`docker_quorum_manager_test` linker fix**:
  both were missing the `Boost::context`/`libboost_context.a` link already
  required by every other Folly-linking test target (undefined reference to
  `boost::context::detail::make_fcontext` when actually exercising Folly
  fibers) — pre-existing, unrelated to this spec, fixed opportunistically
  while verifying a full build.
