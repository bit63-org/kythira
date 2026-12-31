- **The read-write build-cache key is main-only.** It moves from a repository
  secret to the `build-cache-write` environment, which only `main` may use;
  other refs, and real-cloud jobs on `main`, read with the read-only key.
