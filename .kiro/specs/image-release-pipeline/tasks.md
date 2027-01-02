# Implementation Plan — Image release pipeline

Each task is one PR unless noted. Tasks marked **(antikythera)** land in
`bit63-org/antikythera`; the rest land here. Order: 1-2 make every image
buildable from one command per repository; 3-5 sign; 6-7 check and
compare; 8-9 publish and record; 10-12 test and close. Nothing here
assigns a release to hosts (fleet-cells task 13).

Keys live in AWS KMS and CI signs only after Clark approves the run
(Clark, 2026-12-28; design "Signing keys"). The AWS resources of task 3
still need Clark's go to create.

- [ ] 1. **(antikythera)** `release/build-images.sh --profile P --epoch E
  --out DIR`: builds `hull`, the hull installer, `helm_guest`,
  `storage_vm` and `card` (arm64 cross) unsigned from one build tree
  configured by `configs/release_defconfig` (or the CMake options until
  `cardless-host-option` task 1 lands) with the profile's
  `AK_HELM_IMAGE_KEYS` / `AK_HULL_CONTROLLER_KEYS`; leaves out kinds
  whose option is off; writes `build-manifest.json` (kind, file, SHA-256,
  predicted PCR 11/13, toolchain). A CI job runs it on the test profile.
  _Requirements: 1.1-1.3, 1.5, 5.2_
  One image per kind for every server model (design "Decisions made
  building"): waits for antikythera's spec and build that move the
  per-model configuration (hull.conf allow-list, helm guest
  `helm.conf`, card init lines) out of the image into a signed,
  measured record, and for antikythera #363.
  Built in antikythera #393 (merged 12-31; `release/build-images.sh`,
  `release/assemble.sh`, CI job `release images (test fleet)`; docs
  `docs/release-images.md`): all five kinds for the **test fleet
  only** (coordinator's pick, 12-31, easy to change), plus the
  hull-storage UKI and the kvm installer; it refuses any other fleet.
  Open before a real fleet's release, tracked as antikythera
  host-model-profiles tasks 11-15:
  - helm's identity from outside the image: the helm guest's and the
    card's `helm.conf` bake a numeric `server-id`, the host's
    certificate and its controller, so neither is one image per
    fleet; the fleet profile also needs the fleet's helm values
    (controller address and CA, enroll endpoint): the test fleet
    stands its boot CA in for the controller CA (task 11);
  - huge pages on a release hull: no per-machine `hugepages=N` on its
    command line and none reserved at runtime (task 12);
  - images that hold signed images (installer, hull-storage, card
    container): built here from unsigned parts and listed under
    `assemble` in the manifest; the sign stage must sign the inner
    images, run `release/assemble.sh --signed` in the release builder,
    then sign what it makes (task 13; this spec's task 7c);
  - the kvm installer is per model (its `--disk` argument) (task 14);
  - the card carries helm alone (cross-built with `AK_VFIO_USER=OFF`)
    (task 15).

- [x] 2. `releases/`: the fleet profile parser and `releases/fleets/test.conf`;
  `releases/antikythera.ref`, read by the Metal Module job's `AK_REF`;
  `releases/build-images.sh` building `discovery`, `wipe`,
  `kythira_host` (khold, S3), `service_vm` (khold with `ak-khold` from
  task 1's tree, S3) and iPXE unsigned, with the same manifest format;
  `configs/release_defconfig`. Unit tests for the parser's refusals.
  _Requirements: 1, 5.1-5.3_
  Built as `releases/fleet_profile.py` (`check`, `make-run-keys`,
  `resolve`), `releases/fleets/test.conf`, `releases/build-images.sh`
  (writes `build-manifest.json`) and `releases/antikythera.ref` (the
  Metal Module khold job now reads its pin from it). Checked by a full
  local build of all six images with the test profile, packed and
  verified with antikythera's `ak-image-pack` / `ak-image-sign`; two
  builds into different directories gave identical digests (the
  two-pool comparison is task 6).

- [ ] 3. KMS signer and its AWS resources: `releases/kms-sign.py` (Sign
  raw Ed25519 and RSA PKCS#1 v1.5 SHA-256, fetch public keys); the
  OIDC role and key policy as a provisioning script beside
  `scripts/ci-cloud-credentials/` (subject with the immutable prefix);
  a one-off run against a throwaway `ED25519` key proving KMS
  signatures verify with antikythera's check. Needs Clark's go to
  create the keys and role. _Requirements: 3.1-3.3, 3.6_
  - [x] 3a. The code: `releases/kms_sign.py` (`kms:KEY` through the
    `aws` CLI, `file:PATH` for the test fleet's per-run keys; every
    signature verified under the key's own public key before it is
    returned), `releases/tests/fake_aws.py` (a local stand-in for
    `aws kms sign` / `get-public-key` with KMS's algorithm and message
    type rules), `scripts/ci-cloud-credentials/aws/provision-image-release-keys.sh`
    (dry run unless `--apply`; `--proof` for the throwaway key), tested
    in `image-release.yml`'s `sign-tools` job.
  - [ ] 3b. Clark's go: create the throwaway key, run the proof the
    script prints, delete the key; then the `lab` fleet's keys and role.

- [x] 4. Secure Boot signing without the key in-process: Authenticode
  digest, signed attributes, KMS (or test key) signature, PKCS#7
  attach (`osslsigncode`); test that the result equals `sbsign`'s
  signature for the same software key and passes `sbverify`.
  _Requirements: 3.4, 4.1, 4.4_
  Built as `releases/sb_sign.py` (Authenticode digest, PKCS#7 and the
  attach all in Python: byte-identical to `sbsign` for the same key and
  signing time, on the stub, an unaligned PE and a UKI) and
  `releases/make_db_cert.py` (the db certificate self-signed through the
  signer).

- [x] 5. **(antikythera)** `ak-image-sign`: writes detached Ed25519
  signatures into `descriptor.unsigned` / `release.unsigned`, checks the
  descriptor's service against the image's (`/etc/kythira/service-vm`
  for service VMs), and verifies both with `decode_host_image`,
  `decode_host_release` and helm's key check against a given key set.
  Unit tests and a fuzz target for its inputs. _Requirements: 4.2-4.3,
  4.5_
  Built in antikythera's `src/hull/image_sign.{hpp,cpp}` (on hull's own
  `verify_host_image`, helm's release and chunk checks) with
  `--signed-bytes`, signing and verify-only modes.

- [ ] 6. `image-release.yml`, build half: resolve job
  (`release-inputs.json`, epoch, next number), build A (hosted) and
  build B (bit63) in one container image by digest, compare job with
  `diffoscope` on mismatch. Runs on PRs touching `releases/` or the
  image builds. Fix whatever does not reproduce across the two pools.
  _Requirements: 1.4, 2_
  - [x] 6a. `releases/compare_builds.py`: two builds' manifests and files
    (re-hashed, so a manifest cannot hide a difference), fleet, epoch,
    profile and image list; diffoscope reports for the images that
    differ. Two local builds of task 2 match.
  - [ ] 6b. The jobs: a builder container pinned by digest (Ubuntu
    24.04 by digest, apt from snapshot.ubuntu.com at a pinned date, the
    kernel source package and compilers from it), the node binaries
    (`khold_node`, `s3_gateway_node`, `kythira-metal-tpm.so`,
    `kythira-metal-image`) built in it from `release_defconfig` without
    the build cache (a cache hit must not decide a release's bytes) and
    with `-ffile-prefix-map`, then `build-images.sh`, on a hosted runner
    and on bit63, and the compare job. Needs the runners back (push
    freeze) to run.
    Written: `releases/builder/Dockerfile` (Ubuntu 24.04 by digest, apt
    from snapshot 20261228T000000Z, Rust 1.101.0 through a checksummed
    rustup-init, vcpkg at CI's commit installing kythira's manifest with
    g++-13 into `/opt/kythira-deps`, the manifest's digest recorded so a
    stale builder is refused), `releases/builder/build.sh` (node binaries
    with g++-13 and no launcher, antikythera's `ak-khold`,
    `ak-image-pack` and, once on its main, `ak-image-sign` with g++-14,
    kernel and iPXE sources, then `build-images.sh`),
    `release-builder.yml` (builds on PRs that change it, pushes to
    `ghcr.io/bit63-org/kythira-release-builder` from main) and the
    `resolve`, `build` (hosted and bit63) and `compare` jobs, which skip
    until `releases/builder.ref` names a pushed digest. Left: the first
    push, the PR that sets the digest, and fixing what the first two
    builds show does not reproduce.

- [ ] 7. `image-release.yml`, sign half: environment
  `image-release-<fleet>` (main only, Clark required reviewer), sign
  order of Requirement 4, the boot checks of Requirement 6 (OVMF with
  and without the db certificate; QEMU/CH for VM kinds) with predicted
  PCRs compared; on PRs with per-run test keys. Environment settings are
  applied by Clark (the cloud proxy refuses the environments API).
  _Requirements: 3.2-3.5, 4, 6, 10.1-10.2_
  - [x] 7a. `releases/sign_release.py`: the sign order of Requirement 4
    over a build (Secure Boot sign and `sbverify` for UKIs, then
    `ak-image-pack --host`, then the descriptor and release signed
    through `kms_sign.py` and written in by `ak-image-sign`, which
    checks them, the service marker included), writing the release
    directory `publish.py` takes. Discovery and wipe are packed once.
    Tested end to end with real antikythera tools and file keys
    (`KYTHIRA_AK_BIN`), and locally build -> sign -> publish on the
    task 2 build.
  - [ ] 7b. The workflow's sign job in `image-release-<fleet>`, the boot
    checks of Requirement 6 with predicted PCRs, and per-run test keys
    on PRs.
    Written, pull request half: the `sign` job signs the hosted build
    with the run's test keys (`resolve` hands them on in a one-day
    artifact; nothing trusts them) once the antikythera pin has
    `ak-image-sign`, then `releases/boot_check.py` boots every UKI from
    a local disk in QEMU with OVMF's Secure Boot build and swtpm: with
    the db certificate enrolled it must come up locked down and print
    the predicted PCR 11, with another db certificate the firmware must
    refuse it. Checked locally on the task 2 build (discovery and the
    khold host image pass both ways). Written, fleet half: a dispatch
    from main (fleet, channel) runs `fleet-inputs` in
    `image-publish-<fleet>` (profile from its `FLEET_PROFILE`, next
    number from the ledger through `publish.py --next-number`), the two
    builds and the comparison, then `sign-fleet` in
    `image-release-<fleet>`: KMS keys only, the release role assumed
    after Clark's approval and dropped before the boot checks, the
    approver read from the run's approvals API, every UKI booted with
    the profile's db certificate. Not yet run: it needs
    `image-publish-<fleet>`. Left: booting the service VM kinds from
    the release.
  - [ ] 7c. antikythera's images in the release: the build job runs
    antikythera's `release/build-images.sh` (its packages in
    `release/packages.txt`, which the release builder must carry, with
    the arm64 multiarch libraries), and the sign job signs hull.efi,
    the card's UKIs and the helm guest's and storage VM's descriptors
    first, then runs `release/assemble.sh --build OUT --signed DIR`
    (with kythira's service VM images for the installer) in the
    release builder, and signs and packs the installer, hull-storage
    UKI and card container it makes (task 1's "assemble" list).
    Written; `releases/antikythera.ref` now names antikythera's
    `release/build-images.sh` (antikythera #393): `builder/build.sh`
    step 6 runs it into `OUT/ak` (images, unsigned descriptors, parts;
    no build trees); `compare_builds.py` compares `ak/` as `ak/<name>`;
    `sign_release.py` signs hull.efi (packed as `hull`), the card's
    UKIs (parts only) and the helm guest and storage VM (descriptors
    to `--signed` as `*.raw.akhi.raw`), runs `release/assemble.sh`
    through `--assemble` (`releases/builder/assemble.sh`, in the
    builder) once unsigned, which must give the build's bytes, and once
    signed with kythira's signed service VMs for the installer, then
    Secure Boot signs and packs hull-storage (`hull`), packs the card
    container (`card`), and Secure Boot signs each `installer-<model>`
    into `boot/` (metal has no setting for it yet). `boot_check.py`
    boots hull UKIs too (hull-init's PCR line); the card (arm64) and
    the installers are left to antikythera's harbor cases. The builder
    gains antikythera's `release/packages.txt` and the arm64 libraries
    (`releases/builder/arm64-libs.sh`: ports.ubuntu.com has no
    snapshot, so arm64 packages are held to the amd64 snapshot's
    versions and the build fails once ports drops one). antikythera
    builds the test fleet only yet, so another fleet's release holds
    kythira's images alone (build.sh says so). Left: the builder digest
    for the new packages, then the first run with antikythera's images.

- [ ] 8. Publish: `releases/publish.py` (ordered, idempotent writes to
  `v1/images/<digest>/`, conditional ledger put) and metal `PutImage`
  through the admin API with an operator certificate limited to it; the
  `image-publish-<fleet>` environment on the fleet runner; test fleet
  publishes as a GitHub release `images-test-<N>`. Test against a local
  Kythira S3 and metal node in the job. _Requirements: 7, 8.1-8.3_
  - [x] 8a. `releases/publish.py`: checks the signed release directory
    (every object, every digest, optionally every signature with
    `ak-image-sign` and the fleet's public image keys), the number
    against the ledger, then writes objects, ledger entry (conditional
    put) and `PutImage`; idempotent re-runs. Stores `s3://` through the
    `aws s3api` CLI or `dir:`; metal through its SigV4 admin API.
    Tested against `fake_aws.py`'s `s3api` and a local metal stand-in,
    and locally on real signed images.
  - [ ] 8b. The workflow's publish job on the fleet runner against a
    local Kythira S3 and metal node, the `image-publish-<fleet>`
    environment (Clark applies it) and the test fleet's GitHub release.
    Written, pull request half: the `publish` job starts the same
    build's `s3_gateway_node` (co-located, in the builder) and publishes
    the signed release into it twice, checking every signature, so the
    second run proves the conditional ledger write idempotent against
    the real store. Written, fleet half: `publish-fleet` in
    `image-publish-<fleet>` on bit63 publishes with the store key,
    checks every signature against the profile's image keys, and calls
    `PutImage` when the environment names `METAL_URL`; it holds no
    signing right. Not yet run: the lab's environment waits for its S3
    store. Left: a metal node for `PutImage` in the pull request run,
    and the test fleet's GitHub release from main.

- [ ] 9. Audit job: weekly CloudTrail `Sign` events per fleet key against
  the ledger; read-only role; fails on an unmatched signature.
  _Requirements: 3.6, 8.4_
  - [x] 9a. `releases/audit_signs.py`: CloudTrail `Sign` events for the
    fleet's keys (paged `lookup-events`) matched to each ledger entry's
    `signing` window and per-key counts, which `sign_release.py` now
    records; approved signing outside releases (the db certificate, the
    proof, a failed sign run) is a reviewed `--extra` record. Tested
    against `fake_aws.py`'s CloudTrail stand-in.
  - [ ] 9b. The scheduled job and its read-only role (CloudTrail
    lookup, store read), in the provisioning script as a dry run;
    creating the role needs Clark's go with task 3b.
    Written: `image-audit.yml` (weekly, one job per fleet in its
    `image-audit-<fleet>` environment on the fleet's runner; reads the
    ledger with a read-only store key, assumes the audit role, audits
    the last eight days with `releases/audit-extra/<fleet>.json` as the
    approved extras; stops with a notice until the environment's
    variables exist) and the `kythira-image-audit-<fleet>` role in the
    provisioning script (`cloudtrail:LookupEvents` alone). Left:
    creating the role and environment with task 3b.

- [x] 10. Key rotation and retirement: `retired-key-ids` refusal, the
  two-release rotation as a documented runbook with a test-fleet run
  that rotates the image key across two releases; `dbx` entry
  generation for a revoked db certificate. _Requirements: 9_
  Built as `releases/ROTATION.md` (rotate and revoke image keys and the
  db key), `releases/dbx_entry.py` (the `EFI_SIGNATURE_LIST` for a
  revoked db certificate or particular images, byte-identical to
  `sbsiglist`), `sign_release.py` refusing a retired or unknown signing
  key, and a rotation test across two releases with file keys (real
  KMS keys wait for task 3b).

- [x] 11. Boot name: service VM images built with the cell boot name
  (`boot.<cell>.<zone>`) and the boot servers' certificate naming it;
  record the per-cell limit and the `db` enrollment gap for Kythira host
  image hosts in metal-host-lifecycle (design open questions 2-3).
  _Requirements: 5.5_

- [ ] 12. **(antikythera)** harbor case booting a published test release:
  fetch `images-test-<N>`, serve it as a cell boot store, boot hull, a
  helm guest and a service VM from it with the release's keys. Docs:
  `docs/releasing-images.md` here (how Clark cuts a release) and the
  antikythera pointer. _Requirements: 10.3_
