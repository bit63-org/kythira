- **CI cloud identities trust only the `real-cloud-tests` environment.**
  The AWS, GCP and Alibaba CI roles trusted any workflow in the repository
  (`repo:crawlins/kythira:*`), so a pushed branch could assume them without
  declaring the environment and skip its protection rules. Each provisioning
  script now pins the exact environment subject, as Azure and OCI already
  did. The GCP CI account loses project-wide actAs and `storage.admin`, and
  the AWS `ami-build` bundle loses AMI/snapshot sharing and instance
  attribute rewrites. The live roles change only when the scripts are re-run.
