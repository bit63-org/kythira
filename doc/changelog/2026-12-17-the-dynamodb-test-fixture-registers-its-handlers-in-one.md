- **The DynamoDB test fixture registers its handlers in one place.**
  `dynamodb_test_fixture.hpp`'s constructors, which register every API's
  handlers over `local_backend`, are compiled once in
  `kythira_dynamodb_test_fixture` instead of in each of the 22 tests that
  use the fixture. Locally on g++-14 -O3: `dynamodb_query_test` 54 to
  19 s, `dynamodb_capacity_test` 50 to 21 s, `dynamodb_ttl_test` 54 to
  33 s, `dynamodb_table_keys_test` 123 to 72 s, for 44 s once.
