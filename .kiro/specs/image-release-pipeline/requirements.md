# Requirements Document — Image release pipeline

## Introduction

Every image a Kythira or antikythera machine boots is meant to come from a
release pipeline: helm only stores an image whose `HostImage` descriptor
an image signing key signed, host firmware only runs a UKI a fleet db key
signed for Secure Boot, and metal only attests a host against the PCR 11
or PCR 13 its image record holds. The pieces exist on both sides:

- the image builds (`services/metal/images/uki/build.sh` here; antikythera's
  `hull/build-image.sh`, `hull/build-helm-guest.sh`,
  `hull/build-storage-vm.sh`, `hull/build-installer.sh`,
  `card/build-image.sh`), each reproducible apart from the Secure Boot
  signature, each predicting its own PCR 11 or PCR 13;
- `ak-image-pack --host` (antikythera #232), which writes an image's
  `AKIMAGE` manifest and the unsigned `HostImage` descriptor and
  `HostRelease` record, and leaves signing to "the release pipeline";
- the stores that serve released images: the cell boot servers'
  `v1/images/<digest>/` objects helm fetches (fleet-cells design "Host
  boot", antikythera #233), and metal's image records (`PutImage`, with
  the S3 location, digest and expected PCRs).

The pipeline itself does not exist. Every image so far was built inside a
test (harbor, the Metal Module job) and signed with a key the test made
up. Kythira #1375 builds the khold service VM image and stops at "packing
it needs a release pipeline"; the S3 service VM image, the metal host,
discovery and wipe images, and all of antikythera's images are in the
same place.

This spec is that pipeline: build every image from pinned commits of both
repositories, prove the build reproduces, sign it with keys no build job
and no controller can reach, check that the signed bytes boot, and
publish them where helm, metal and the boot servers find them. It does
not roll a release out to hosts; assigning a released image is the
controller's (fleet-cells task 13, waves).

### What this spec does not cover

- Rolling releases out (waves, canaries, halts): fleet-cells
  Requirement 13 and task 13.
- The software releases of the server binaries (`nightly.yml`); the
  image pipeline builds its own binaries from the same commits.
- Machine images (AMIs) that tenants boot: those are `ak-image-pack`
  image volumes (oar-blk Requirement 8), published by EC2's image API.
- Building the boot servers and rack caches that serve the images
  (fleet-cells task 10). This spec writes to their store.

## Glossary

- **Image**: one bootable artifact of a kind `HostImageKind` names: `hull`,
  `kythira_host`, `discovery`, `wipe`, `card`, `helm_guest`,
  `storage_vm`, `service_vm` (with its service, khold or s3_storage).
- **Release**: one set of images built from one pair of commits (kythira,
  antikythera) and one fleet profile, numbered and signed together.
- **Fleet profile**: the public, deployment-specific values images are
  built with: the controller public keys (`AK_HULL_CONTROLLER_KEYS`), the
  image public keys (`AK_HELM_IMAGE_KEYS`), the storage and boot CAs,
  khold's controller keys, the boot URL a service VM image carries, the
  Secure Boot db certificate, and the rollout channel numbers. No secret
  is ever in a profile.
- **Image key**: an Ed25519 key that signs `HostImage` descriptors and
  `HostRelease` records, named by a non-zero 16-bit key ID.
- **db key**: the RSA key whose certificate is in the hosts' UEFI `db`,
  that signs UKIs for Secure Boot.
- **Build stage**, **sign stage**, **publish stage**: the pipeline's three
  jobs (design "Stages"). Only the sign stage touches a signing key; only
  the publish stage holds a write credential for a fleet's store.
- **Release ledger**: the append-only record of every release a fleet's
  keys signed (design "Release ledger").

## Requirements

### Requirement 1: Every image from one pinned source

**User Story:** As an operator, I want every image in a release built
from exactly named commits, so that I know what runs on a host and can
build it again.

#### Acceptance Criteria

1. A release SHALL be built from one kythira commit on `main` and one
   antikythera commit on `main`, and SHALL record both SHAs, the fleet
   profile's SHA-256, the toolchain (compiler versions, container image
   digests), the Linux source tarball's SHA-256 and `SOURCE_DATE_EPOCH`
   in its release manifest.
2. The build SHALL make every image kind both repositories define:
   antikythera's `hull`, `helm_guest`, `storage_vm`, `card` and the hull
   installer; kythira's `discovery`, `wipe`, `kythira_host` (khold and S3
   storage) and `service_vm` (khold and S3 storage), and metal's iPXE
   binary.
3. An image kind whose build option is off in the release's defconfig
   (antikythera `cardless-host-option`: `AK_CARDLESS_HOSTS`,
   `AK_HOST_STORAGE_VM`) SHALL be left out of the release, and the
   manifest SHALL say so; it SHALL NOT be built from a different
   configuration.
4. `SOURCE_DATE_EPOCH` SHALL be the later of the two commits' committer
   times, so the same commits give the same epoch.
5. No build input SHALL be fetched by a moving name: base images by
   digest, the Linux source and every download by SHA-256, vcpkg by the
   repository's baseline, antikythera by SHA.

### Requirement 2: Reproducible before signed

**User Story:** As an operator, I want a second, independent build to
produce the same bytes, so that a compromised build runner cannot slip
its own image past the signing step.

#### Acceptance Criteria

1. The build stage SHALL run twice, on two runner pools that share no
   machine (a GitHub-hosted runner and a bit63 runner), and SHALL compare
   the SHA-256 of every unsigned image, initramfs and predicted PCR.
2. The sign stage SHALL refuse to sign unless both builds agree on every
   digest and the artifact it was handed has those digests.
3. A mismatch SHALL fail the release with the list of differing files,
   and SHALL keep both builds' outputs for diffing (`diffoscope`).
4. Each build image's predicted PCR 11 (UKIs) or PCR 13 (service VM,
   helm guest and storage VM images) SHALL be part of what is compared.

### Requirement 3: Signing keys out of reach of builds and controllers

**User Story:** As an operator, I want the image keys and the db key used
only by the sign stage, only for a release I approved, so that neither a
compromised build nor a compromised controller can make a host boot its
own image.

#### Acceptance Criteria

1. Signing keys SHALL be non-exportable keys in AWS KMS (`ED25519` for
   image keys with `ED25519_SHA_512` over the raw message, `RSA_2048`
   with `RSASSA_PKCS1_V1_5_SHA_256` for the db key). _Clark chose AWS
   KMS with CI signing after his approval (2026-12-28); design "Signing
   keys" records the alternatives he did not take._
2. Only an IAM role assumable through GitHub OIDC from the sign stage's
   environment (`image-release-<fleet>`, subject
   `<immutable prefix>:environment:image-release-<fleet>`) SHALL be
   allowed `kms:Sign` on a fleet's keys. The key policy SHALL deny
   `kms:Sign` to every other principal, the account root included, and
   SHALL deny any key policy change that would widen it except by a
   separate break-glass role.
3. The environment SHALL allow only `main` and SHALL require Clark's
   approval for every run, so a release cannot be signed without a
   person seeing which commits it is.
4. The sign stage SHALL sign only bytes it computed from the build
   stage's artifacts in the same run: the image descriptor's
   `[0x00, 0x40)`, the release record's `[0x00, 0x60)`, and the UKI's
   Authenticode digest. It SHALL NOT accept bytes to sign from any input.
5. Each fleet SHALL have its own keys; the harbor and CI fleet SHALL have
   test keys that can never be in a production fleet profile (design
   "Fleets").
6. Every `kms:Sign` on a fleet's keys SHALL be in CloudTrail, and an audit
   job SHALL compare those calls against the release ledger and report
   any signature the ledger does not account for (Requirement 8).

### Requirement 4: Signed in the right order

**User Story:** As a maintainer, I want the Secure Boot signature applied
before an image is packed, so that the descriptor's digest is the digest
of the bytes the firmware boots.

#### Acceptance Criteria

1. A UKI (`hull`, `kythira_host`, `discovery`, `wipe`, `card`, the hull
   installer) SHALL be Secure Boot signed first, then packed with
   `ak-image-pack --host`, then its descriptor and release signed.
2. Images that are not booted by UEFI firmware (`helm_guest`,
   `storage_vm`, `service_vm`) SHALL be packed as built; only their
   descriptor and release are signed.
3. A service VM image SHALL be packed with `--kind service-vm --service
   khold` or `--service s3_storage` matching the service it was built
   for, and the pipeline SHALL refuse a release whose descriptor's
   service byte differs from the image's `/etc/kythira/service-vm`.
4. The Secure Boot signature SHALL verify with `sbverify` against the
   fleet profile's db certificate before the image is packed.
5. Every signed descriptor and release SHALL verify against the fleet
   profile's image public key with antikythera's own decoders
   (`decode_host_image`, `decode_host_release` and the signature check
   helm uses) before publishing.

### Requirement 5: Fleet profiles

**User Story:** As an operator, I want each fleet's trust anchors to be
an explicit, reviewed input, so that an image for one fleet can never be
built with another fleet's keys by accident.

#### Acceptance Criteria

1. A fleet profile SHALL be one file (`releases/fleets/<fleet>.conf`
   format, design "Fleet profiles") holding only public values, and the
   pipeline SHALL refuse a profile with a private key in it.
2. The pipeline SHALL pass the profile's values to each build through the
   options the builds already take (`-DAK_HELM_IMAGE_KEYS`,
   `-DAK_HULL_CONTROLLER_KEYS`, `--ca`, `--service-env`, `--boot-url`),
   never by editing sources.
3. The profile's image public keys SHALL include the key that signs the
   release; the pipeline SHALL refuse to sign with a key ID the profile
   does not name (an image helm could not verify).
4. A production fleet's profile SHALL live in its environment's
   configuration, not in the public repository; the harbor and CI test
   fleet's profile SHALL be in the repository.
5. A service VM image SHALL carry a cell-level boot name, not one boot
   node's address, so that one image serves every boot node of a cell
   (design "Boot URL").

### Requirement 6: Checked before published

**User Story:** As an operator, I want each signed image booted once
before it is published, so that a release that cannot boot never reaches
the boot servers.

#### Acceptance Criteria

1. Every signed UKI SHALL boot under OVMF with Secure Boot on and only the
   fleet profile's db certificate enrolled (`hull/boot-smoke.sh`'s way),
   to the point where it prints its PCR 11, and that value SHALL equal
   the predicted one.
2. The same check with the db certificate left out SHALL be refused by
   the firmware, so the test proves the signature is what let it boot.
3. Every service VM, helm guest and storage VM image SHALL boot under
   Cloud Hypervisor or QEMU far enough to read a test provisioning frame
   (the existing `*_boot_check` / smoke scripts), with the measured PCR
   13 equal to the predicted one.
4. A failure SHALL stop the release before anything is written to a
   fleet's store.

### Requirement 7: Published where helm and metal find it

**User Story:** As an operator, I want a release, once approved, to be
fetchable by every helm and boot node of the fleet, and registered with
metal, without hand-copying files.

#### Acceptance Criteria

1. The publish stage SHALL write each image as `data`, `manifest`,
   `descriptor` and `release` under `v1/images/<hex digest>/` in the
   fleet's boot store (fleet-cells design "Host boot"), writing
   `release` last so a reader never sees a release whose objects are
   missing.
2. Writing SHALL be idempotent: an object that exists with the same bytes
   is left; an object that exists with other bytes fails the release
   (content addressing means that cannot happen honestly).
3. The publish stage SHALL register each Kythira-booted image with metal
   (`PutImage`: name, role, kind, S3 location, digest, expected PCR 11
   or PCR 13) through metal's admin API, as an operator identity that
   holds only that permission.
4. The publish stage SHALL run on a runner that reaches the fleet's store
   and admin API (for Clark's lab, a bit63 runner), and SHALL hold only
   that fleet's write credential, never a signing key.
5. Publishing SHALL NOT assign the release to any host. The output SHALL
   be the release number and the `HostRelease` digests the controller's
   rollout takes as input.

### Requirement 8: Release ledger and audit

**User Story:** As an operator, I want a record of every release each key
signed, so that I can tell whether a signature exists that I did not
approve.

#### Acceptance Criteria

1. Each release SHALL append one entry to its fleet's release ledger:
   release number, both commits, profile digest, every image's kind,
   service, digest, descriptor and release digests, PCRs, key IDs, the
   approving GitHub user and the workflow run.
2. Release numbers (`image_version`) SHALL be strictly increasing per
   fleet and SHALL be taken from the ledger, not from a run counter that
   a re-created workflow would reset.
3. The ledger SHALL be stored in the fleet's boot store
   (`v1/releases/<number>`) with object lock or versioning, and for the
   test fleet also as a GitHub release `images-test-<number>`.
4. A scheduled audit job SHALL list CloudTrail `Sign` events for the
   fleet's keys and fail if their count or times do not match the
   ledger's sign stages.

### Requirement 9: Key rotation and revocation

**User Story:** As an operator, I want to replace an image key or the db
key without stranding hosts, and to withdraw a key that leaked.

#### Acceptance Criteria

1. An image key SHALL be rotated in two releases: the first adds the new
   key ID to the profile's image public keys (so new hull and helm builds
   accept it) and is signed with the old key; the second, once the first
   is on every host, is signed with the new key.
2. Revoking an image key SHALL be a release whose profile drops it, signed
   with a remaining key, after which helm refuses images signed with the
   dropped key ID (helm checks stored images again before boot).
3. Rotating the db key SHALL add the new certificate to the hosts' `db`
   (through the provisioning path that enrolls it today) before any image
   is signed with it, and revoking one SHALL add its certificate or the
   revoked images' hashes to `dbx`.
4. The pipeline SHALL refuse to sign with a key ID marked retired in the
   profile.

### Requirement 10: Testable without production keys

**User Story:** As a maintainer, I want the whole pipeline exercised on
every change to it, so that the first real release is not the first run.

#### Acceptance Criteria

1. A pull request that touches the pipeline SHALL run the build stage
   (both pools), the sign stage with the test fleet's keys, and the
   checks of Requirement 6, and SHALL NOT run the publish stage.
2. The test fleet's keys SHALL be software keys generated per run (or
   KMS keys in a separate test account) whose public halves the test
   profile takes from the run, so no long-lived key signs test images.
3. antikythera's harbor SHALL have a case that boots a hull, helm guest
   and service VM from a test release's published objects, rather than
   from images it built itself, so the boot path from the store is
   tested end to end.
