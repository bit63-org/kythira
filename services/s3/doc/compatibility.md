# Compatibility profile

`.kiro/specs/s3-compatible-storage/` Requirements 3 and 18.1. Kythira S3's
goal is that an unmodified S3 client cannot tell it from Amazon S3 except
where this page and [unsupported.md](unsupported.md) say so.

## The `aws` profile

The default profile is S3's own limits, defaults and error shapes
(`include/kythira/s3/s3_compat.hpp`):

| Limit | S3's value | Bucket tag that relaxes it |
|---|---|---|
| Largest object | 5 TiB | `kythira:compat:max-object-bytes` |
| Largest single PUT | 5 GiB | `kythira:compat:max-put-bytes` |
| Parts per upload | 10,000 | `kythira:compat:max-parts` |
| Smallest part (but the last) | 5 MiB | `kythira:compat:min-part-bytes` |
| PUT/COPY/POST/DELETE per prefix per second | 3,500 | `kythira:compat:put-rate` |
| GET/HEAD per prefix per second | 5,500 | `kythira:compat:get-rate` |
| Buckets per account | 10,000 | none (cluster setting) |

A bucket's `kythira:compat:*` tags (set with `PutBucketTagging`, values in
bytes or per second) override the cluster's values for that bucket; a tag
with an unknown name or a non-numeric value is an ordinary tag. New
buckets get S3's defaults: Object Ownership `BucketOwnerEnforced` (ACLs
disabled) and Block Public Access on. Error codes, messages and HTTP
statuses are never relaxed.

Past a prefix's rate, requests get `503 SlowDown`, which every SDK backs
off and retries; a prefix is the key up to its last `/`
(`s3_rates.hpp`).

The daemon runs the `aws` profile for the whole cluster; relaxing it
cluster-wide is a `service_options` field with no environment variable
yet, so a deployment relaxes limits per bucket.

## Where Kythira differs on purpose

- **Bucket names** are global per cluster, as on S3, unless
  `KYTHIRA_S3_ACCOUNT_NAMESPACES=1` gives each account its own.
- **Concurrent writes to one key** are ordered by when each write commits
  to the index, not by when S3 would have received it. Two overlapping
  PUTs of the same key both succeed and the later commit wins; S3 says
  the latest request time wins. A client cannot observe the difference
  without racing its own writes.
- **Replication** copies get the destination's own version ids (S3 keeps
  the source's, which only its internal path can do) and replication
  metrics and time control are stored but not acted on.
- **The archive tier** keeps GLACIER and DEEP_ARCHIVE bytes in a cloud
  object store; Intelligent-Tiering's archive tiers are not offered.
- **Signatures**: SigV4 only (header and presigned, every payload mode);
  SigV2 and SigV4a are refused.
- **Bucket ABAC**: with ABAC on, `PutBucketTagging` and
  `DeleteBucketTagging` answer `InvalidRequest` (use `TagResource` and
  `UntagResource`); AWS documents only that they stop taking effect, not
  the error. `GetBucketAbac` on a bucket that never set it answers
  `Disabled`.
- **S3 Control** is served only for tagging general purpose buckets
  (`TagResource`, `UntagResource`, `ListTagsForResource`), on the S3
  endpoint itself: a request under `/v20180820/` with `x-amz-account-id`
  is S3 Control's, whatever its host. Its other operations and resources
  (access points, Storage Lens, Access Grants, Batch Operations) answer
  `NotImplemented`.

## How compatibility is checked

- Ceph s3-tests and MinIO mint run in CI against the co-located and the
  four-way split layouts, each held to a checked-in expected-failures list
  that may only shrink (`tests/conformance/`).
- The AWS CLI, boto3, the Java, Go and JS SDKs, rclone, Mountpoint and
  Kythira's own S3 client run their scenarios against both layouts in CI.
- A differential compares Kythira's answers with recordings of real S3
  ([differential.md](differential.md)), and a dispatch-only bundle runs
  s3-tests, `aws s3 sync`, replication, SSE-KMS and notifications against
  real S3 side by side (`../aws-interop/`).
- Every operation in the pinned botocore model is implemented or listed in
  [unsupported.md](unsupported.md) with the error it returns.
