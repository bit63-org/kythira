- **The DynamoDB migration paths test no longer crashes, and a crash no
  longer fails the Coverage job.** The DynamoDB test cluster fixture's
  HTTP helper checked its own signed request with `BOOST_REQUIRE`, and
  the migration paths and strong cluster tests call it from worker
  threads. Boost.Test is not thread-safe, so even passing checks racing
  the main thread's could crash the run (SIGSEGV, "last checkpoint" at
  `dynamodb_cluster_fixture.hpp:574`). The helper now prints a message
  and aborts instead. Separately, the Coverage job merges profiles with
  `scripts/merge-coverage-profiles.py`. It leaves out a profile that a
  crashed test left corrupt, with a warning, but only up to the number
  of tests the ctest log shows crashing or timing out. Any other
  unreadable profile or merge error still fails the job. (#1443)
