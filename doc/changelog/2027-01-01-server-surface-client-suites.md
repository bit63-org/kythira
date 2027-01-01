- **Client libraries' server-command tests run against Kythira.** The
  client-suite run now selects redis-py's, go-redis's and ioredis's
  tests of `CONFIG`, `CLIENT`, `MONITOR`, `SLOWLOG`, `LATENCY`, `TIME`,
  `MEMORY` and `DEBUG`. Three fixes came with them: `SLOWLOG` logs
  itself and keeps a subcommand's name, as Redis does; `COMMAND LIST`
  takes `FILTERBY`; and `INFO`, `TIME`, `COMMAND`, `LOLWUT` and
  `CONFIG GET` queue inside `MULTI` (`.kiro/specs/redis-general-data-types/`
  task 45).
