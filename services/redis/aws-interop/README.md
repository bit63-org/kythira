# Redis AWS interop bundle

Evidence that applications written for AWS's managed Redis work against
Kythira (`.kiro/specs/redis-general-data-types/` Requirement 25), without
paying AWS on every CI run.

| Part | Where | Spends money |
|---|---|---|
| Recorded ElastiCache and MemoryDB transcripts replayed against the gateway (25.1) | `redis_differential_replay_test`, case `aws_recordings_replay_against_the_gateway`, over `services/redis/tests/differential/recs/aws/` | no |
| ElastiCache access strings parsed by the ACL to the same permissions (25.3) | `redis_differential_replay_test`, case `elasticache_access_strings_grant_what_redis_grants`, over `recs/acl/access-strings.json` | no |
| Re-recording, client suites against AWS, IAM auth tokens, cost report (25.2) | this directory, run by `.github/workflows/redis-aws-interop.yml` | yes, well under $1 a run |
| Phase 2 against AWS: cluster-mode cache, ACL users, cluster client suite, Lua scripts and function library, pub/sub fan-out, notifications, topology (36.2) | the same run: `services/redis/docker/clients/phase2_check.py`, `interop-library.lua`, `redis-py-cluster.txt` | in the same run |

## What a run does

`run.sh`, on a GitHub runner with the interop role's credentials:

1. creates a security group in the default VPC, ElastiCache users and user
   groups (a password user `app` and an IAM user per engine), two
   ElastiCache Serverless caches (Valkey 8, Redis OSS 7; usage limits 1 GB
   and 5,000 ECPU/s), a cluster-mode ElastiCache cache (Valkey 8, two
   shards of a primary and a replica on `cache.t4g.micro`, TLS, its own
   parameter group with `notify-keyspace-events KEA`) and a MemoryDB
   cluster (Valkey, one `db.t4g.small` node, TLS). The cluster-mode cache
   and MemoryDB also get a user `reader` with
   `on ~ro:* -@all +@read +@connection`. All are named `kyt-ri-<run id>`
   and tagged `kythira:redis-interop`;
2. uploads the client and recorder images to a bucket of its own and
   launches a `t3.small` runner in the same VPC, with presigned URLs to
   fetch them and to upload its results, so the runner holds no AWS
   credentials;
3. the runner (`runner-job.sh`) checks an ElastiCache IAM auth token, made
   by botocore exactly as Kythira's IAM conformance run makes one for
   Kythira's `auth=iam` users, against each cache; records the
   differential streams (seeds 1-3, RESP2 and RESP3, keys hash-tagged into
   one slot) with `redis_differential_record`; runs the redis-py,
   go-redis and ioredis suites with TLS; runs redis-py's cluster-mode
   tests (`redis-py-cluster.txt`) against the cluster-mode cache and
   MemoryDB; and runs `phase2_check.py` against every endpoint: the same
   EVAL scripts and `interop-library.lua` function library, a pub/sub
   fan-out (three subscribers on different nodes, one pattern subscriber,
   50 messages, then sharded pub/sub), keyspace notifications, ACL
   commands and the reader's allowed and refused commands, and the cluster
   topology commands, each answer reduced to a comparable form;
4. compares each suite's JUnit report with Kythira's latest run on main
   (`redis-module.yml`'s `redis-client-suites-docker` artifact), puts the
   phase 2 answers of every endpoint (and Kythira's, given
   `KYTHIRA_PHASE2_RESULTS`) in one table, checks where they disagree
   first, writes `report.md` and `cost.md`, and deletes everything, also
   on failure or
   cancellation. Anything it could not delete fails the run and is listed
   in `leftovers.txt`.

The artifact holds the recordings (`recs/`), the suite reports, the IAM
check results and the two reports. The recordings go into
`services/redis/tests/differential/recs/aws/` in a pull request; the replay
test then covers them on every CI run. If they show differences, each one
either becomes a row of the difference table or a fix.

The runner's user data carries the run's password and the IAM tokens.
Both die with the run: the users are deleted at the end, and a token lasts
15 minutes.

## Before the first run

Clark, once:

```sh
scripts/ci-cloud-credentials/aws/redis-interop/provision-role.sh \
    --github-org bit63-org --github-repo kythira
gh variable set AWS_REDIS_INTEROP_ROLE_ARN --body <the ARN it prints>
gh variable set REDIS_AWS_INTEROP_ENABLED --body true
```

and create the `redis-aws-interop` environment with himself as required
reviewer. When `policy.json` changes (the cluster-mode cache added
replication, cache subnet and cache parameter group permissions), run
`provision-role.sh` again; it replaces the role's policy in place. `REDIS_AWS_INTEROP_REGION` overrides the region (default
`us-east-1`; `aws_helpers.py cost` prices us-east-1).

## Each run

Each run needs Clark's go in his own words. Dispatch with the
`approved_by` input saying whose go and where; the environment then waits
for his review as well.

```sh
gh workflow run redis-aws-interop.yml -f approved_by="Clark, <where>"
```

MemoryDB takes about 20 minutes to create and as long to delete, so a run
takes about an hour and a half.

## Phase 2 against Kythira

`phase2_check.py` takes any endpoint, so Kythira's side of the comparison
is the same script against a gateway built with the phase 2 options:

```sh
PW=ops-secret python3 services/redis/docker/clients/phase2_check.py \
    --host <gateway> --port 6379 --user ops --password-env PW \
    [--cluster] [--reader-user <user with the reader access string>] \
    --out kythira-phase2/kythira.json
```

Pass that directory as `KYTHIRA_PHASE2_RESULTS` to `run.sh` (or run
`aws_helpers.py compare-phase2 <run>/phase2 kythira-phase2` on a
downloaded artifact).

CI does this on every Redis Module run. The answers of run 48552291154
(2026-12-10) are in `services/redis/tests/differential/recs/aws/phase2/`,
and `client_suites_test.cpp`'s `phase2_answers_match_aws` case starts the
three-gateway cluster with `KYTHIRA_REDIS_CLUSTER_MODE=on` (over the
ordered keyspace) and runs the client image's `phase2` suite:
`phase2_check.py --cluster --reader-user reader`, then `phase2_compare.py`, which fails the job when Kythira answers
a check unlike every AWS target and the difference is not listed in
`services/redis/docker/clients/phase2-expected.txt`. Its rules (one value
per cluster node, error text without case, topology held to slot coverage
and state, commands every AWS target blocks) are in its docstring. After a
new run, copy its `phase2/*.json` over the recorded ones.
