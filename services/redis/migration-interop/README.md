# Redis migration interop bundle (real AWS)

`.kiro/specs/redis-migration-tooling/` task 10, Requirement 14.2: every
migration path between Kythira and AWS's managed Redis, run against the
real services. The CI half of task 10 (the checked-in ElastiCache and
MemoryDB backups under `services/redis/tests/golden/rdb/aws/`, imported
and verified key by key) is the integration case
`managed_service_backups_import_and_verify` and costs nothing; this
bundle is the half that spends money.

**Every run needs Clark's go in his own words.** The workflow
(`.github/workflows/redis-migration-interop.yml`) is dispatch-only and
never scheduled; it runs only with the `REDIS_MIGRATION_INTEROP_ENABLED`
repository variable set to `true`, waits for the `redis-aws-interop`
environment's reviewer, and takes the approval as an input it records.

## What a run does

| step | where | what |
|---|---|---|
| sources | `run.sh` | ElastiCache Redis OSS 7.1, cluster mode off, one `cache.t4g.micro` node; MemoryDB Valkey, one `db.t4g.small` node; both TLS, each with a password user and an IAM user |
| seed | runner | 2,000 strings (a fifth with deadlines), 200 each of hashes, lists, sets and sorted sets, a 600-field hash, ten keys in ElastiCache's database 1, the `kytmig` function library |
| backups | `run.sh`, runner | each service snapshots its cache and exports the snapshot to S3; the runner imports each file into Kythira with `kythira-redis-migrate import ... DB 0` and verifies the result against the live source (`verify ... FULL`); database 1's keys must not land |
| copy in | runner | `copy` from each source into Kythira as the source's IAM user while a writer changes the source, a catch-up copy once the writer stops, then a full verify |
| copy out | runner | `copy` from Kythira back to each source while a writer changes Kythira, catch-up, full verify |
| exports | runner, `run.sh` | `export` Kythira's keys as RDB 10 (ElastiCache Redis OSS 7.1) and RDB 11 (MemoryDB Valkey 7.3); each service seeds a new cache from its file (`--snapshot-arns`) |
| restored | runner | each restored cache verified against Kythira, and `FCALL kytmig_echo` answers there |
| report | `run.sh` | `report.md` (one row per step: keys counted, differences, exit status), `cost.md`, `leftovers.txt` |

Kythira on the runner is one `redis_gateway_node` in a container, raised
to format level 5 (typed values, the catalog, functions). Keys are named
`ec:*` and `mdb:*` by source, so each verify compares one source's keys.

## How the pieces talk

The services answer only inside their VPC, so `run.sh` (on the GitHub
runner, with the role's credentials) launches a runner instance there
(`runner-job.sh` as its user data) that holds **no AWS credentials**:

- the runner says it has reached a step by uploading a marker to a
  presigned URL (`ready/<step>`), and `run.sh` answers with that step's
  settings at another presigned URL (`steps/<step>.env`): presigned GETs
  of the backups, the restored caches' endpoints, and the IAM auth token
  for the next copy. Tokens are made per step because a token is good for
  15 minutes to connect;
- the tool reads the token with `PASSWORD-ENV KYTHIRA_MIGRATE_TOKEN` as
  the password of the IAM user (`rediss://<iam-user>@host:port`), which
  is IAM authentication as ElastiCache and MemoryDB define it. The tool's
  own `IAM` option (which signs its own tokens from AWS credentials) is
  not used, since the runner has none; its signer is covered by the unit
  tests against Kythira's verifier;
- the runner uploads its exports and, at the end, `results.tar.gz`, to
  presigned PUTs, then powers off (the instance terminates on shutdown).

## Cost and cleanup

About $0.30 for a two-hour run (`aws_helpers.py cost --bundle migration`
prices it from the elapsed time): two `cache.t4g.micro` nodes, two
`db.t4g.small` nodes, a `t3.medium` runner and its public IPv4 address at
most; snapshots and the bucket hold a few MB for an hour or two.

Teardown runs on every exit, failure and cancellation included, and asks
again until each resource is gone: both replication groups, both MemoryDB
clusters, every snapshot named after the run, the users, user group, ACL,
subnet groups, security group, runner and bucket. Anything still there
fails the run and is listed in `leftovers.txt`; every resource is tagged
`kythira:redis-interop=<run id>` and named `kyt-ri-mig-<run id>*`.

## Setup (Clark, once)

1. Run `scripts/ci-cloud-credentials/aws/redis-interop/provision-role.sh`
   again: the role the AWS interop bundle uses gained the snapshot,
   bucket-policy and MemoryDB IAM-auth permissions this bundle needs.
2. `gh variable set REDIS_MIGRATION_INTEROP_ENABLED --body true`.
3. The `redis-aws-interop` environment and `AWS_REDIS_INTEROP_ROLE_ARN`
   are shared with the AWS interop bundle and need nothing new.

## Reading a failure

- `report.md` names the failed steps; each step's tool output is
  `<step>.txt` in the artifact (`difference ...` lines name keys).
- `runner.log` is the runner's whole log, `kythira.log` the gateway's.
- `events.txt` holds what ElastiCache and MemoryDB said about the run's
  resources; a restore from Kythira's export that never becomes
  available shows its reason there.
- `runner-console.txt` appears when the runner went silent.
