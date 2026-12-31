# Releasing boot images

How a fleet's boot images are built, signed and published: hosts' UKIs,
service VM images, the boot node's iPXE binary, and antikythera's hull,
helm guest, storage VM and card images. The design is
`.kiro/specs/image-release-pipeline/`; the scripts are in `releases/`.

A release is **per fleet**. Every image bakes the fleet's public trust
anchors (image keys, controller keys, CAs) and the cell's boot name, so
a release built for the test fleet is useless to production and the
other way round.

## Before the first release of a fleet

These need Clark's own go, and each is a one-off:

1. The fleet's AWS KMS keys (an Ed25519 image key, an RSA 2048 db key)
   and its release role, created with
   `scripts/ci-cloud-credentials/aws/provision-image-release-keys.sh`:
   a dry run by default, `--apply` only after the go.
2. The GitHub environment `image-release-<fleet>`, with Clark as its only
   reviewer, holding the role's ARN. The sign job runs in it, so no
   release is signed until Clark approves that run.
3. The fleet profile: the image keys' public halves, the controller
   keys, the db certificate, the CAs, the cell boot name
   (`boot-url https://boot.<cell>.<zone>/`) and the channels, in the
   format of `releases/fleets/test.conf` with literal values. A real
   fleet's profile is the `FLEET_PROFILE` variable of its
   `image-publish-<fleet>` environment, not a file in this public
   repository; the db certificate is also committed as
   `releases/fleets/<fleet>-db.pem` for review. The db certificate
   comes from the `image-db-cert.yml` workflow, which runs as the
   release role in `image-release-<fleet>` (only that role may sign
   with the db key); its summary gives the audit record for
   `releases/audit-extra/<fleet>.json`. Check a profile with
   `python3 releases/fleet_profile.py check FILE`.
4. The GitHub environment `image-publish-<fleet>`, main only and with
   no reviewer (the approval is at `image-release-<fleet>`), holding:
   variables `FLEET_PROFILE`, `IMAGE_STORE` (`s3://BUCKET[/PREFIX]`),
   `IMAGE_STORE_ENDPOINT` (the fleet's Kythira S3), `IMAGE_STORE_CA`
   (the PEM of the CA the store's certificate chains to, when that is
   the fleet's own rather than a public one), and `METAL_URL`
   and `METAL_REGION` once metal takes `PutImage`; secrets
   `IMAGE_STORE_WRITE_ACCESS_KEY_ID` and
   `IMAGE_STORE_WRITE_SECRET_ACCESS_KEY` (a store key that may read and
   write the bucket and nothing else), and `METAL_ACCESS_KEY_ID` and
   `METAL_SECRET_ACCESS_KEY` with `METAL_URL`. Its jobs run on bit63,
   or on the repository variable `KYTHIRA_X64_RUNNER`.
5. The db certificate in every host's UEFI `db`. BF2 hosts get it from
   server-provisioning's Redfish steps; metal's `khold` and `s3_storage`
   hosts have no such step yet, so it is enrolled by hand
   (metal-host-lifecycle open question 6).
6. Each boot node's TLS certificate carries `DNS:boot.<cell>.<zone>`,
   issued by the profile's `boot-ca`, and the cell's resolver points
   that name at the boot nodes.

## Cutting a release

1. Pin antikythera: `releases/antikythera.ref` names the antikythera
   commit the release builds (the Metal Module workflow reads the same
   file). Change it by pull request like any other source.
2. Dispatch **Image release** (`.github/workflows/image-release.yml`)
   from main with the fleet and the channel. The workflow:
   - **resolves** the profile from `FLEET_PROFILE` and the next release
     number from the ledger (`v1/releases/<N>` in the fleet's store,
     `publish.py --next-number`), in `image-publish-<fleet>`;
   - **builds twice**, on a hosted runner and a bit63 runner, from the
     builder container pinned by digest, with `releases/build-images.sh`
     and antikythera's `release/build-images.sh`, then compares the two
     with `releases/compare_builds.py`. Any byte that differs stops the
     release; the diffoscope report is an artifact of the run;
   - **waits for Clark** at the `image-release-<fleet>` environment:
     open the run, **Review deployments**, tick `image-release-<fleet>`
     and approve. The ledger records the approver as GitHub reports it;
   - **signs**, as the fleet's release role, with `releases/sign_release.py`: Secure Boot signs each
     UKI and metal's iPXE binary through KMS (`sb_sign.py`, checked with
     `sbverify`), packs every image but iPXE with `ak-image-pack`, then signs each descriptor and the
     release record with the image key through KMS (`kms_sign.py`). The
     keys never leave KMS. Then every UKI boots under Secure Boot with
     the fleet's db certificate (`boot_check.py`);
   - **publishes** from the fleet's runner, which holds no keys, with
     `releases/publish.py`: the images to `v1/images/<digest>/`, the
     signed iPXE binary to `v1/boot/<digest>/snponly.efi`, the
     ledger entry last and only once (`If-None-Match: *`), and each
     Kythira image to metal with `PutImage`. It prints the
     `KYTHIRA_METAL_DISCOVERY_IMAGE`, `_WIPE_IMAGE` and
     `_IPXE_BINARY` settings for the boot nodes.
3. Roll the channel forward in the controller; hosts take the release
   at their next boot or update.

Every KMS signature a release makes is counted in its ledger entry's
`signing` block. The audit job (`releases/audit_signs.py`) reads
CloudTrail with a read-only role and fails on any signature with a
fleet key that no release or approved extra accounts for.

## Rotating or revoking a key

See `releases/ROTATION.md`: an image key rotates across two releases,
the db key needs the new certificate in `db` first, and a revoked image
or certificate goes into `dbx` as an EFI signature list made by
`releases/dbx_entry.py`.

## What runs today

The scripts and their tests are built and run end to end with local
stand-ins (`releases/tests/fake_aws.py` for KMS, S3 and CloudTrail; file
keys instead of KMS). The workflow runs those tests in its `sign-tools`
job on every pull request that touches the pipeline, and has the build
stage's `resolve`, `build` and `compare` jobs, which run once
`releases/builder.ref` names a builder: `release-builder.yml` builds
`releases/builder/Dockerfile` and pushes it from main, and a pull
request copies the digest it prints into that file. After them, on
pull requests, `sign` signs the hosted build with this run's test keys
and boots every UKI under Secure Boot (`releases/boot_check.py`), and
`publish` publishes the result twice into a Kythira S3 started in the
job. `image-audit.yml` runs the audit weekly once a fleet's
`image-audit-<fleet>` environment exists. A dispatch runs the fleet
jobs instead (`fleet-inputs`, `sign-fleet`, `publish-fleet`); they need
`image-publish-<fleet>`, which for the lab waits for the lab's S3 store
and the lab profile's controller keys, CAs and boot name. Not yet in
the workflow: the test fleet's GitHub release, booting the service VM
kinds in the sign stage, and a metal node for `PutImage` in the pull
request run.

To try a release locally:

```sh
python3 releases/fleet_profile.py make-run-keys /tmp/rk
python3 releases/fleet_profile.py resolve releases/fleets/test.conf \
    --run-keys /tmp/rk --out /tmp/rp.json
releases/build-images.sh --profile /tmp/rp.json --epoch 1767225600 \
    --bin BUILD/bin --ak-bin AK_BUILD/src --kernel-src LINUX \
    --ipxe-src IPXE --out /tmp/rel
python3 releases/sign_release.py --build /tmp/rel --profile /tmp/rp.json \
    --number 1 --channel dev --image-key file:/tmp/rk/image.key \
    --db-key file:/tmp/rk/db.key --ak-bin AK_BUILD/src --out /tmp/sr \
    --kythira "$(git rev-parse HEAD)" --antikythera "$(cat releases/antikythera.ref)" \
    --approver local --run local
python3 releases/publish.py /tmp/sr --store dir:/tmp/store \
    --ak-image-sign AK_BUILD/src/ak-image-sign --image-keys "$(jq -r '.["image-keys"]' /tmp/rp.json)"
```

`make-run-keys` writes throwaway keys (`image.key`, `db.key` and
`db.pem`, the CAs and the controller keys) and `resolve` puts their
public halves into the profile, as the pull request job does: nothing
signed this way is accepted by a real fleet.
