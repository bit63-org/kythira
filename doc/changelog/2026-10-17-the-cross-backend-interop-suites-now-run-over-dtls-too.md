- **The cross-backend interop suites now run over DTLS too.** Each
  client and server pair runs over DTLS-PSK and over DTLS-PKI, with each
  side verifying the other's certificate against one CA. Each backend's
  DTLS server is also checked to refuse a plaintext client, which is the
  case that caught the libcoap downgrade. Separately, the libnyoci DTLS
  server could not start on a host with no IPv6, because it reserved its
  port on an IPv6 socket; it now falls back to IPv4.
