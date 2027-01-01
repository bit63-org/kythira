- **The Redis gateway answers `SORT` and `SORT_RO`.** Lists, sets and
  sorted sets sort with `BY`, `LIMIT`, `GET`, `ASC`, `DESC`, `ALPHA` and
  `STORE`, matching Redis 7.4 in 1,500 recorded cases (the stored lists
  included). Pattern keys must share the sorted key's group unless
  transactions are on (otherwise `-CROSSSLOT`), and need a user who may
  read every key, as in Redis. `SORT … STORE` needs format level 12.
  Scripts run `SORT`, but refuse `BY` and `GET` patterns.
