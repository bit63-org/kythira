- **`_install_snapshot_retry_policy` now takes effect.** The node used
  the error handler's built-in InstallSnapshot retry policy and ignored
  the configured one. The default is the same, so only a configuration
  that changed it behaves differently.
