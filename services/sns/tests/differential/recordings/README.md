# Amazon SNS recordings

Each `aws-seed-N.json` is one run of `../sns_differential.py run --real-aws`
against real Amazon SNS in us-east-1: the seeded operation mix and SNS's
normalised answers. `sns-module.yml`'s client job replays each one against
`sns_node` (`../run_replay.sh`) and fails on any difference `allow.json`
does not list. Before that it runs the self-check: the mix twice against
`sns_node`, which must answer alike. Seeds 1-3 come from SNS Module run
51980842990 (December 26, 2026).

A recording touches a real AWS account, so each one needs Clark's go in
his own words. A run is a few hundred SNS API requests: topic and
subscription calls, publishes to subscriptions whose queue never exists,
and tags. That is inside SNS's free tier (the first million requests a
month), well under one cent past it. The run deletes its topics and
subscriptions at the end, even when it fails, and sends nothing outside the
account. To record:

```
AWS_PROFILE=<profile> python3 sns_differential.py run --real-aws \
    --region us-east-1 --seed N --steps 150 --out recordings/aws-seed-N.json
```

Before committing a recording, check it for anything account-specific the
normaliser missed. The account id and region should appear only as
`<account>` and `<region>`, and subscription ids only as `<sub-N>`. Then
run `run_replay.sh` and fix each difference in Kythira, or list it in
`allow.json` as `{op, path, why}` (`[n]` indexes in a path are written
`[*]`).
