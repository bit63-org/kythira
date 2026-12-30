- **Trusted services can create KMS grants for their callers.** A
  service that forwards its caller to Kythira's KMS (Kinesis, DynamoDB,
  EC2...) can now call `CreateGrant` as that caller, as AWS lets EBS do
  on a customer's key. The grant still needs the caller's own
  `kms:CreateGrant` permission, and a key policy can limit it with
  `kms:ViaService`. Other key administration still goes only through
  the KMS listener.
