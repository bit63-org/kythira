- **Kythira speaks AWS IAM and STS.** The `iam-compatible-auth` spec is
  complete. `iam_node` serves the IAM and STS Query APIs, so the AWS SDKs,
  the AWS CLI and Terraform's AWS provider manage users, roles and
  policies on Kythira and get temporary credentials from it unchanged.
  Every request is decided by one policy evaluator, checked against a
  498-case corpus. The Redis gateway, and later S3, Kinesis and DynamoDB,
  authorize through a local read replica that refuses everything once it
  falls behind. The Redis gateway also takes ElastiCache-style IAM auth
  tokens. See [iam.md](../iam.md).
