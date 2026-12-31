- **TLS hot-reload**: `reload_tls_material()`/`enable_auto_reload()` for both
  `cpp_httplib_server`/`cpp_httplib_client` and `coap_server`/`coap_client`,
  plus `ca_test_fixture::renew()` and `temp_cert_files::replace_atomically()`
  (atomic write-tmp-then-rename) so certificate rotation never serves a
  half-written file.
