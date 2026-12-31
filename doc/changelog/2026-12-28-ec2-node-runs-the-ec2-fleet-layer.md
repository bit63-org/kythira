- **`ec2_node` runs the EC2 fleet layer.** With the data layer on, every
  member can take helm's management link (`EC2_LINK_PORT`), the server
  group's leader signs each recorded command with an Ed25519 key that
  stays on a PKCS#11 token (`EC2_SIGNER_PKCS11_URI`) and answers storage
  roles' certificate requests, and an internal mutual-TLS listener
  (`EC2_ADMIN_PORT`) takes the admin calls that register servers and
  rotate signing keys. Core's PKCS#11 session gains Ed25519 signing and
  key generation (ec2-compatible-api task 12a-2a).
