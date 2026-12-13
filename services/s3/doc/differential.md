# Differential test against Amazon S3

Task 22 of `.kiro/specs/s3-compatible-storage/` (Requirement 17.5), the
part that costs nothing in CI. A seeded operation mix runs once against
real S3 and its normalised answers are checked in as recordings; CI
replays the same mix against Kythira, co-located and split, and compares
step by step. The design follows the SQS and Kinesis differentials
(`services/sqs/doc/differential.md`).

The tool is `tests/differential/s3_differential.py`; recordings and the
accepted differences live in `tests/differential/recordings/`.

## What the mix does

Each run makes two buckets, `kythira-diff-<seed>-<hex>` and the same name
with `-v`, which gets versioning on, and chooses moves with a seeded
random generator:

- an object put with a random size (0 bytes to 300 KB), content type,
  metadata, cache and disposition headers, tags and checksum algorithm,
  then a HEAD, a GET, a ranged GET (in range, a suffix, an open end, past
  the end, a backwards range), conditional GETs on the ETag it
  answered and a wrong one, an `If-Unmodified-Since` in the past, and
  sometimes a conditional PUT (`If-None-Match: *`) over it;
- copies, with the metadata copied or replaced, onto itself and from a
  missing key;
- listings, V2 and V1, with prefixes, a delimiter, `StartAfter`, owners
  and page sizes from 1 up, paged to the end;
- single and batch deletes, a missing key among them;
- multipart uploads of a 5 MiB part and a small one: completed (then a
  HEAD of part 1 and a ranged GET across the seam), completed with a wrong
  ETag, completed with a small first part, or aborted, then the parts
  listed and a late part sent;
- on the versioned bucket: two versions, an older one read by id, a
  delete marker, the marker removed, a version deleted, the versions
  listed after each;
- object and bucket tags set, read and removed;
- deliberate errors: a missing bucket or key, a non-empty bucket deleted,
  a wrong `Content-MD5`, an invalid bucket name, a malformed version or
  upload id, a bucket created twice;
- the buckets' versioning and location read.

It empties and deletes its buckets at the end, even after a failure.

## Keeping the answers comparable

Most of what S3 answers is a pure function of the requests: ETags (the
MD5 of a single PUT, MD5-of-MD5s for a multipart upload), checksums,
lengths, metadata, a listing's keys and order, and error codes. The
normaliser leaves those alone and replaces the rest:

- times, request ids, owner ids and display names become `<time>`,
  `<request-id>`, `<owner>` and `<owner-name>`;
- version ids, upload ids and continuation tokens are opaque, so each
  distinct value becomes `<version-N>`, `<upload-N>` or `<token-N>`,
  numbered by first appearance. Two runs that hand out ids in the same
  places compare equal, and a request naming one (an older version, the
  next page) is recorded with its placeholder;
- the bucket prefix becomes `<prefix>`, and a URL `<endpoint>/<path>`,
  virtual-hosted made path-style: the recording addresses
  `<bucket>.s3.amazonaws.com`, the replay `https://127.0.0.1:P/<bucket>`;
- an object body becomes its length and SHA-256; a request body longer
  than 32 bytes is recorded the same way;
- a batch delete's `Deleted` and `Errors` entries are compared as sets.

An error compares as its code and HTTP status. Its message and the extra
fields of its body (`Key`, `RangeRequested`, `ArgumentName`...) are notes
that fail only with `--strict-messages`. A comparison stops at the first
step whose request differs, since every later step diverges.

## Running it

```
# The mix twice against Kythira; both runs must answer alike.
s3_differential.py self-check --endpoints https://127.0.0.1:P,https://127.0.0.1:P

# Replay the recordings against one endpoint.
s3_differential.py compare --endpoint https://127.0.0.1:P \
    --recording tests/differential/recordings/ \
    --allow tests/differential/recordings/allow.json
```

`AWS_CA_BUNDLE` names the layout's CA. `tests/differential/run_replay.sh`
does both against `tests/conformance/layout.py`'s co-located or split
layout; `s3-module.yml`'s clients job runs it for each. The ctest
`s3_differential_tool` unit-tests the normaliser and the comparison
offline.

## Recordings

Recording against real S3 needs Clark's go each time. The AWS interop
bundle (`../aws-interop/`, `.github/workflows/s3-aws-interop.yml`)
records seeds 1-3 on every run and leaves them in its artifact; by hand,
`tests/differential/recordings/README.md` has the command. Until the
first recordings are checked in, CI runs the self-check only.

The rest of task 22 is that bundle: s3-tests against S3 and Kythira
compared, `aws s3 sync` both ways with checksums and metadata, replication
from Kythira to a real bucket, SSE-KMS with a real key and notifications to
a real SQS queue. It is dispatch-only behind the `S3_AWS_INTEROP_ENABLED`
variable and the `s3-aws-interop` environment, and each run needs Clark's
go (`../aws-interop/README.md`).
