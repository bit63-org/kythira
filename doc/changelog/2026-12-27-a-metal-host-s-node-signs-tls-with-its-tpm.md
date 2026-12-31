- **A metal host's node signs TLS with its TPM.** A role image's TLS key
  never leaves the machine's TPM, and the node binary it runs now uses it
  without any change: `kythira-metal-tpm.so`, an OpenSSL provider, turns
  the key file the image writes (the key's 32 unique bytes) into a key
  the TPM signs for, and the image starts its service with
  `OPENSSL_CONF` and `KYTHIRA_NODE_TLS_*` pointing at it. Handshakes in
  TLS 1.3 and 1.2, both ends of mutual TLS, are checked against a
  software TPM (metal-host-lifecycle task 7b-2a).
