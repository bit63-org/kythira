- **Redis replicated ACL.** With `KYTHIRA_REDIS_ACL_MODE=catalog` the
  users live in the catalog group and `ACL SETUSER`, `DELUSER`, `GETUSER`,
  `LIST`, `USERS`, `WHOAMI`, `CAT`, `GENPASS`, `LOG`, `DRYRUN`, `SAVE` and
  `LOAD` work; a change is installed on every gateway before it replies,
  and connections already logged in see it at their next command. The
  ACL file is imported once on the cluster's first start and afterwards
  only by `ACL LOAD`. `>password` is hashed with PBKDF2 on the gateway;
  Redis's `#<sha256>` needs `KYTHIRA_REDIS_ACL_ALLOW_SHA256`. Kythira's
  roles, certificate subjects, IAM mode and mutable prefixes are
  `kythira:` rules. `ACL LOG` keeps each gateway's last 128 refusals. Off
  by default per node (`file` mode, as before); the build switch
  `CONFIG_REDIS_GATEWAY_REPLICATED_ACL` defaults on
  (`.kiro/specs/redis-general-data-types/` task 31). See
  `doc/redis-gateway.md`, "The replicated ACL".
