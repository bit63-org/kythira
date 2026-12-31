- **The DynamoDB cluster tests share one daemon stack.** Five in-process
  cluster tests each instantiated `run_cluster<memory_storage>`; it is
  now compiled once in `kythira_dynamodb_run_cluster_memory` and
  declared `extern` for them, which took
  `dynamodb_gateway_cluster_test` from 456 s to 270 s on clang++-18
  (task 5).
