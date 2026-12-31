- **Migrations log in to ElastiCache and MemoryDB IAM users.** `IAM
  elasticache|elasticache-serverless|memorydb <region> <name>` signs a
  SigV4 connect token with the gateway's AWS credentials before every
  connection; the job keeps only the service, region and name
  (`.kiro/specs/redis-migration-tooling/` task 8, Requirement 10.2).
