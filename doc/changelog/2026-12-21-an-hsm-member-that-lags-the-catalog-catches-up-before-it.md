- **An HSM member that lags the catalog catches up before it says a
  token is not there.** `C_OpenSession` and `C_InitToken` checked the
  member's own catalog replica and whether it hosted the token's group
  yet. A member that had not applied a token's creation or binding
  answered `CKR_TOKEN_NOT_PRESENT`, and one that had, but whose
  maintenance pass had not created the group, answered
  `CKR_DEVICE_ERROR`, for a token that exists. `hsm_node_cluster_test`'s
  `no_secret_reaches_a_data_directory` hit it on main when a member was
  slow just after setup. Such a call now takes a catalog read-index round
  (which also creates the groups of the tokens it names) and checks
  again. A failed cluster test case now prints its node logs to stderr,
  where CI shows them.
