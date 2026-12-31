- **A failure to construct any provider's client exits 2 instead of
  aborting.** The OCI client resolves its namespace in its constructor,
  outside the CLI's `try`, so an unreachable endpoint or bad credential ended
  in `std::terminate` (shell status 134). The OCI message now also says that
  `KYTHIRA_OCI_NAMESPACE` skips the lookup.
