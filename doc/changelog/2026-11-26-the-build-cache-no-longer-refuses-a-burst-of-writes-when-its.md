- **The build cache no longer refuses a burst of writes when its
  credential cache entry expires.** The HTTP front end remembers a
  successful login for five minutes. When the entry lapsed under 32
  concurrent writers, each request paid its own PBKDF2 check, and past
  the limit of four concurrent checks the rest were answered 503: the
  container matrix's 32 x 2 MiB cell lost 19 of 64 PUTs on main.
  Concurrent checks of the same credentials now share one derivation,
  and the matrix reports each failed PUT's status code.
