# Amazon S3 recordings

Each `aws-seed-N.json` is one run of `../s3_differential.py run --real-aws`
against real Amazon S3 in us-east-1: the seeded operation mix and S3's
normalised answers. `s3-module.yml`'s clients job replays each one against
the co-located and the split layout (`../run_replay.sh`) and fails on any
difference `allow.json` does not list.

None is checked in yet. Until then the replay runs only its self-check
(the mix twice against Kythira, which must answer alike).

A recording touches a real AWS account, so each new one needs Clark's go
in his own words. The AWS interop bundle (`../../../aws-interop/`) records
seeds 1-3 on every run and leaves them in its artifact. A run of 300 steps is a few hundred requests
and a few tens of MiB uploaded, all deleted within minutes: well under a cent. It
empties and deletes the buckets it made even when it fails. Record by hand
with the boto3 the replay uses (`../../evidence/requirements.txt`), so both
sides send the same requests.

```
python3 -m venv /tmp/s3diff
/tmp/s3diff/bin/pip install -r services/s3/tests/evidence/requirements.txt
AWS_PROFILE=<profile> /tmp/s3diff/bin/python services/s3/tests/differential/s3_differential.py \
    run --real-aws --region us-east-1 --seed N --steps 300 \
    --out services/s3/tests/differential/recordings/aws-seed-N.json
```

Check the file for anything account-specific the normaliser missed before
committing it: the canonical user id, the account id and
`amazonaws.com` should not appear (owners are `<owner>`, URLs
`<endpoint>/<prefix>...`).

`allow.json` lists `{op, path, why}` entries for known, accepted
differences; `[n]` indexes in a path are written `[*]`, and `op` may be
`*`. Error messages and the extra fields of an error body are notes, not
failures, unless `--strict-messages` is given.
