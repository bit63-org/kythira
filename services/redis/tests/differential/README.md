# Redis differential suite

The scaffold for `.kiro/specs/redis-general-data-types/` task 14
(Requirement 23.2): one seeded command stream goes to Kythira's gateway and to
the reference servers, Redis 7.2 and Valkey 8, in RESP2 and RESP3, and every
reply is compared.

| File | What it is |
|---|---|
| `redis_differential.hpp` | reply parser, seeded generator (`shapes()`), comparison rules (`rules()`), recording format, difference table |
| `redis_differential_unit_test.cpp` | all of the above without containers, plus a check that `recs/` still matches the generator (in CTest) |
| `redis_differential_replay_test.cpp` | `recs/` replayed against an in-process three-node gateway cluster (snapshot isolation, shards cut at "e"), in CTest: the quick check for a command PR |
| `redis_differential_test.cpp` | the container run (`docker-redis-differential-tests`): the daemon, live reference servers, Docker and rootless Podman |
| `recs/` | what Redis 7.2 and Valkey 8 answered to the default streams (seeds 1-3, 600 commands) |
| `recs/aws/` | what ElastiCache Serverless (Valkey, Redis OSS) and MemoryDB answered to the same streams with hash-tagged keys (Requirement 25.1), from the AWS interop bundle (run 48552291154, 2026-12-10, generator version 2) |
| `recs/aws/reference/` | Redis 7.2 and Valkey 8's answers to the generator version the AWS recordings were made with, for the replay's engine split (see below) |
| `recs/acl/access-strings.json` | what Redis 7.2 and Valkey 8's `ACL DRYRUN` say of each ElastiCache access string and probe in `redis_acl_probes.hpp` (Requirement 25.3) |
| `redis_acl_probes.hpp` | the access strings, the probes (an argument vector per command) and that recording's format |
| `redis_differential_record.cpp` | the recorder the AWS bundle runs in the VPC: one endpoint, plaintext or TLS, password or IAM token (`services/redis/aws-interop/`) |
| `../../docker/differential/` | compose file, shared gateway settings (`kythira.env`), ACL |

## What counts as a match

A Kythira reply passes when it equals the Redis 7.2 reply **or** the Valkey 8
reply (the two disagree in places, for example the nested `MULTI` error), or
when a rule in `rules()` covers it:

- `clock`: a harness tolerance (positive `TTL` within 2 s, `PTTL` within
  2000 ms, any positive `EXPIRETIME`/`PEXPIRETIME`, since an absolute expiry
  depends on when the stream ran);
- `D<n>`: a row of the design's difference table (D1 float increments in
  binary128; D2 byte order for collections, `KEYS` and the `SCAN` family,
  compared as sets with the same cursor);
- `G<n>`: a known gap. Every gap names the task that closes it, and that task's
  PR deletes the rule. The unit test lists the rule ids, so a new gap is a
  visible change in review. There are none today: G1 (`STRLEN` in `MULTI`)
  closed with task 11 and G2 (`GETRANGE` end clamp) with task 3.

A gap that would abort a `MULTI` block is kept out of the general shapes and
given a shape of its own that leaves state unchanged (`multi_unsupported`
ends in `DISCARD`), so one gap does not make every later reply differ.

Anything else is `DIFFERS` and fails the run.

## Running it

CI runs `docker-redis-differential-tests` in `redis-module.yml`'s container
job, on Docker and rootless Podman, and uploads
`build/redis-differential-out/` (`difference-table.md`, `recs/`). Locally:

```sh
cmake --build build --target docker-redis-differential-tests
```

Environment knobs are documented at the top of `redis_differential_test.cpp`
(seeds, stream length, Kythira services, output directory,
`KYTHIRA_DIFF_KEEP_UP`). Where Docker Hub rate-limits `library/redis`, set
`KYTHIRA_DIFF_REGISTRY=mirror.gcr.io/`.

## Adding a command

Generator version 8 covers every shipped command but those listed, with a
reason, in `excluded_commands()` (identity, whole-server, random, blocking
and Kythira-only commands); the unit test fails when a shipped command is in
neither place. When a task ships a command, add its shape to `shapes()` (or
an exclusion) and bump `k_generator_version`, then regenerate `recs/` and
update the fingerprint in `seed_one_is_stable`. Delete any `G<n>` rule the
task closes.

A new shape or key family goes in with `since` set to the new version, so
`generator_options::version` can still reproduce every older stream
exactly: the AWS recordings keep the version they were made with (a run
costs money and needs Clark's go), and the unit test checks each against
the stream of its own version. Version 3 added the sorted-set shapes and
the `<letter>:z:<tag>` keys, version 4 the geo shapes and the
`<letter>:g:<tag>` keys, version 5 the stream shapes and the
`<letter>:x:<tag>` keys, version 6 the consumer-group shapes and the
`<letter>:y:<tag>` keys, version 7 the bitmap and HyperLogLog shapes and
the `<letter>:b:<tag>` and `<letter>:p:<tag>` keys, version 8 `LCS`,
`SUBSTR`, `SORT` and `SORT_RO` (no `BY nosort`, whose order is the value's
own, and no `BY` or `GET` pattern naming other keys, D15: `GET #` only);
version 2's stream is pinned by a second
fingerprint in `seed_one_is_stable`. When `recs/` moves to a new version,
copy the old local recordings to `recs/aws/reference/` first if the AWS
recordings still use that version, since the replay takes the other
engine's answer for a split from recordings of the same version.

Random commands are generated so their answers are deterministic: `SPOP`,
`SRANDMEMBER` and `HRANDFIELD` take a count past any collection's size, and
`SCAN`/`HSCAN`/`SSCAN` a `COUNT` past the stream's key space, so every server
answers in one call with cursor 0 (`ZSCAN` and `ZRANDMEMBER` too). Geo
points and search centres keep to three places a degree across, so
searches find members. Members at exactly the same distance can come back
in another order after a `COUNT` cut (design D12); no recorded stream has
such a tie, and a regenerated one that does needs a rule. Stream shapes
always give explicit entry IDs (never `*`, which reads the clock), read
a single key with `XREAD` outside `MULTI` (several keys only inside it,
where the replay's front end has transactions), and compare `XINFO
STREAM` but for its `radix-tree-keys` and `radix-tree-nodes`, which
count Kythira's 128-entry chunks rather than Redis's nodes (D13).
Consumer groups live on their own `<letter>:y:<tag>` streams (the first
three letters only, so groups, consumers and pending entries pile up), a
family no other shape switches to, so `XINFO STREAM FULL`, which prints
delivery and seen times, never meets a group. Bit writes (`SETBIT`,
`BITFIELD`, `BITOP`'s destination) land on `<letter>:b:<tag>` keys only, so
the binary values they make are never read back whole; bit reads also meet
plain strings and hashes. HyperLogLog sketches live on `<letter>:p:<tag>`
(the first four letters, so merges meet), which no shape reads whole,
because Redis's `PFCOUNT` writes its cached count into the value and
Kythira's does not (D14); `PFCOUNT` and `PFMERGE` now and then name a plain
string or a set, for both `WRONGTYPE` answers. Idle tests are 0 or an hour
and set idle times 0 or two hours, so every `XCLAIM` and `XAUTOCLAIM`
decides alike on every server; the `idle` rule lets only the idle and
inactive times that `XPENDING`'s extended form and `XINFO CONSUMERS` print
differ. One shape runs a consumer's whole round (join, add, read, then
look, claim, auto-claim or acknowledge), so there are pending entries to
claim. `XREADGROUP` never blocks here; `redis_blocking_test` covers it.
Collection keys are `<letter>:h|s|l|z|g|x:<tag>` (and `y` for groups); one
key in twelve comes from another family, so `WRONGTYPE` is compared too.
Both the container run and the replay raise the format gate before
streaming: `KYTHIRA.FORMAT UPGRADE` to level 12 (`SORT … STORE`)
in the container run (`KYTHIRA_DIFF_FORMAT_LEVEL` lowers it), and in the
replay, whose cluster has no catalog group to carry an `UPGRADE` past 4,
`UPGRADE 3` and then `KYTHIRA.FORMAT GATE 9` on each shard's leader.

The `bitcount` rule covers the one place the references are older than
the Redis Kythira follows: Redis 7.4 reads `BITCOUNT`'s range before the
key, so a malformed range is a syntax error on a missing key too, where
Redis 7.2 and Valkey 8 answer 0.

## AWS recordings and access strings

ElastiCache Serverless and MemoryDB are always clustered and refuse a
multi-key command across slots, so their streams use the tag `{s<seed>}`:
the same commands, every key in one slot. The replay compares each AWS
recording alone, with two allowances: the difference table's rules, and,
where Redis 7.2 and Valkey 8 themselves disagree (the nested `MULTI`
error), the other engine's answer taken from the local recordings of the
same seed. On top of those, `aws_rules()` lists what AWS itself does
unlike open-source Redis, so the gateway is right to answer otherwise:
`A1`, ElastiCache Serverless does not offer `KEYS` or `OBJECT`; `A2`, its
unknown-command error is worded its own way. Anything else is `DIFFERS`.
A new AWS-only rule names the run that first showed it.

The access strings are checked by logging in to the in-process cluster as
a user per string (`user asN <secret> none <access string>`) and sending
every probe, so the gateway's own key extraction is what is compared with
`ACL DRYRUN`. Adding a string or a probe makes the recording stale (the
case fails until it is regenerated as below).

## Regenerating recs/

The reference servers alone, no Kythira build needed:

```sh
KYTHIRA_DIFF_KYTHIRA_SERVICES= KYTHIRA_DIFF_OUT=/tmp/diff \
  build/tests/docker_chaos/docker_redis_differential_test
cp /tmp/diff/recs/redis-seed*.json /tmp/diff/recs/valkey-seed*.json \
  services/redis/tests/differential/recs/
cp /tmp/diff/recs/acl/access-strings.json services/redis/tests/differential/recs/acl/
```

`recs/aws/` comes only from the AWS interop bundle
(`services/redis/aws-interop/README.md`), which needs Clark's go per run.
