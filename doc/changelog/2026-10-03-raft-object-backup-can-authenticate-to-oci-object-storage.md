- **`raft_object_backup` can authenticate to OCI Object Storage and Alibaba
  OSS.** Both arms built an empty config and nothing filled it in, so OSS
  failed every request with `access_key_id is empty` and OCI aborted. They
  now read the `KYTHIRA_OCI_*` and `KYTHIRA_ALIBABA_*` variables the
  real-cloud suites already use (`KYTHIRA_OCI_AUTH` picks `api_key`,
  `security_token` or `instance_principal`), report every missing variable
  in one message with exit 1, and never print a secret's value. `--help` and
  `doc/cloud_object_persistence.md` list each provider's variables.
