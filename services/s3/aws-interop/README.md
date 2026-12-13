# S3 AWS interop bundle

Kythira's S3 against real Amazon S3 (`.kiro/specs/s3-compatible-storage/`
task 22, Requirement 17.5), run by `.github/workflows/s3-aws-interop.yml`.
It spends money, so it is dispatch only, never scheduled, and **every run
needs Clark's go in his own words**. The workflow's `approved_by` input
records whose go it was and where.

## What a run does

The workflow builds `s3_gateway_node` (as `s3-module.yml` does, with the
index on Raft), then, in the `s3-aws-interop` environment, assumes the
bundle's role and runs `run.sh`, which starts a co-located Kythira layout
on the runner that reaches AWS as the role and:

1. makes a KMS key (tagged `kythira:s3-interop=<run id>`) and an SQS queue
   (`kyt-s3i-<run id>-events`);
2. runs the checks (`interop.py checks`), each against S3 and Kythira side
   by side:
   - **sync**: `aws s3 sync` of a small tree (empty, one byte, one past the
     CLI's multipart threshold, nested, blanks and non-ASCII in names) up
     and down; a second sync each way must copy nothing; one object with
     metadata, a content type and a SHA-256 checksum, and the multipart
     one, read back with `HEAD` from both, which must agree;
   - **replication**: a versioned Kythira bucket replicating to a real S3
     bucket; every version reaches S3 with its bytes, content type,
     metadata and tags, and Kythira's status says `COMPLETED`;
   - **sse-kms**: the real KMS key by header, by bucket default and on a
     multipart upload; Kythira reads its objects back and answers the
     encryption headers S3 answers;
   - **notifications**: both buckets send to the real queue; the test
     event, `ObjectCreated:Put` and `ObjectRemoved:Delete` arrive from
     both, and Kythira's records carry every field S3's do (extra fields
     are notes);
3. records the differential's seeds (`SEEDS`, default 1 2 3; 300 steps
   each) against S3 and replays them against Kythira
   (`../tests/differential/`);
4. unless the `s3tests` input is off, makes two IAM users for Ceph
   s3-tests (which signs with a key pair and no session token), runs the
   suite against S3 and against Kythira with the same markers left out as
   in CI (`../tests/conformance/run_s3tests.sh`), and compares them by test
   (`s3-tests.md`).

Then it deletes everything named after or tagged with the run (buckets
with every version and upload, the queue, the users and their keys) and
schedules the KMS key for deletion in 7 days, whatever state the run got
to. Anything it could not delete fails the run and is listed in
`leftovers.txt`. A failed check fails the run too; the differential and
s3-tests comparisons are reports.

## What comes out

The artifact `s3-aws-interop-<run id>` holds `report.md` (also the job
summary), `checks.json`, `differential.txt`, `s3-tests.md` with both
JUnit files, `cost.md` and the recordings under `recs/`. The recordings go
under `../tests/differential/recordings/` in a pull request of their own,
after a look for anything account-specific (`run.sh` warns when a
recording names the account or an AWS host).

## Cost

Well under $0.50 a run; `cost.md` gives an upper bound. Most of it is
s3-tests' requests (tens of thousands of PUTs and GETs at most). The KMS
key bills by the hour until it is scheduled for deletion; storage is a few
hundred MiB for minutes.

## One-time setup

With IAM-admin credentials, locally:

```sh
scripts/ci-cloud-credentials/aws/s3-interop/provision-role.sh \
    --github-org bit63-org --github-repo kythira
gh variable set AWS_S3_INTEROP_ROLE_ARN --body <the ARN printed>
gh variable set S3_AWS_INTEROP_ENABLED --body true
```

and create the `s3-aws-interop` environment with Clark as its required
reviewer. The role may touch only `kyt-s3i-*` buckets and queues, KMS keys
carrying the `kythira:s3-interop` tag, and `kyt-s3i-*` IAM users that
carry the `kyt-s3i-user-boundary` permissions boundary (the script creates
it), so a user it makes can reach nothing but the run's buckets.

## Trying the checks without AWS

`interop.py`'s S3 side uses boto3's and the CLI's default endpoint, so
`AWS_ENDPOINT_URL_S3` points it at a second Kythira layout. Only the sync
check runs that way (the others need real KMS and SQS). The offline tests
are `test_interop.py` (ctest `s3_aws_interop_tool`).
