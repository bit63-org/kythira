- **The Redis gateway expires single hash fields.** `HEXPIRE`,
  `HPEXPIRE`, `HEXPIREAT`, `HPEXPIREAT` (with `NX`, `XX`, `GT`, `LT`),
  `HPERSIST`, `HTTL`, `HPTTL`, `HEXPIRETIME` and `HPEXPIRETIME` answer
  as Redis 7.4 does, matching it in 600 recorded runs in RESP2 and
  RESP3. A field past its deadline is gone for every command at once,
  `HLEN` included (D24). The writes need format level 13
  (`KYTHIRA.FORMAT UPGRADE 13`). `DUMP` of such a hash answers RDB 12
  and `RESTORE` takes Redis 7.4's; MULTI and scripts run the commands
  too. The group leader reclaims expired fields in the background and
  raises `hexpired`, and RDB imports carry field deadlines. Redis 8's
  `HGETDEL`, `HGETEX` and `HSETEX` answer as Redis 8.0 does, in 600 more
  recorded runs.
