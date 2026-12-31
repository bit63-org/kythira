- **Checked against real AWS, not just its documentation.** The Terraform
  provider's IAM calls were recorded against a real account: 53 actions,
  all implemented, and a unit test keeps that list covered. AWS's own
  policy simulator agreed with the corpus on 71 of 73 cases. On the other
  two, a Deny `NotPrincipal` naming a user with its account, and a
  same-account grant to the account under a permissions boundary, real S3
  requests matched the corpus and contradicted the simulator. Kythira
  follows real AWS.
