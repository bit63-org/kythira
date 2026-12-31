# Design Document — Image release pipeline

## Overview

```
 Clark pushes tag images-<fleet>-request (or dispatches) on main
        │
        ▼
 ┌─ resolve ────────────┐  kythira SHA, antikythera SHA (pinned in
 │ (hosted, no secrets) │  releases/antikythera.ref), profile digest,
 └──────────┬───────────┘  SOURCE_DATE_EPOCH, next release number
            │
   ┌────────┴────────┐
   ▼                 ▼
 ┌─ build A ──────┐ ┌─ build B ──────┐   every image, unsigned; predicted
 │ GitHub-hosted  │ │ bit63 runner   │   PCRs; build-manifest.json
 └────────┬───────┘ └────────┬───────┘
          └───── compare ────┘           digests must match (Req 2)
                    │
                    ▼  environment image-release-<fleet>: Clark approves
 ┌─ sign ───────────────────────────┐
 │ hosted, OIDC → role → kms:Sign   │  sbsign UKIs (db key) → ak-image-pack
 │ no fleet store credential        │  → Ed25519 descriptor + release
 │                                  │  → verify with antikythera decoders
 │                                  │  → boot checks (OVMF, CH/QEMU)
 └────────────────┬─────────────────┘
                  ▼  environment image-publish-<fleet>
 ┌─ publish ────────────────────────┐
 │ fleet runner (bit63 for the lab) │  v1/images/<digest>/{data,manifest,
 │ fleet store write credential,    │  descriptor,release}; metal PutImage;
 │ metal operator cert; no keys     │  ledger v1/releases/<N>
 └──────────────────────────────────┘
                  │
                  ▼
     release number + HostRelease digests → controller rollout
     (fleet-cells task 13; not this pipeline)
```

The pipeline is one workflow in kythira, `.github/workflows/image-release.yml`,
with four jobs. It calls one build entry point per repository, so each
repository keeps owning how its images are made, and the workflow owns
only ordering, keys and publishing.

## Which repository owns what

| Piece | Owner | Why |
|---|---|---|
| hull UKI, hull installer, helm guest, storage VM, BF2 card image | antikythera | its build scripts, its kernel configs, its init programs |
| `ak-image-pack --host`, `HostImage`, `HostRelease`, helm's checks | antikythera | its formats (#232, #362); helm is the verifier |
| `release/build-images.sh` (antikythera's entry point) | antikythera | one command that builds all of its kinds from a profile |
| `ak-image-sign` (fills in descriptor and release signatures from a detached Ed25519 signature, and verifies) | antikythera | signature placement is its format's business |
| discovery, wipe, kythira host and service VM images, iPXE | kythira | metal's `images/` builds |
| `releases/build-images.sh` (kythira's entry point) | kythira | as above, for metal's kinds |
| `image-release.yml`, fleet profiles, KMS signer, publisher, ledger, audit | kythira | the store and registry it publishes to are Kythira services (boot servers, metal), and kythira already pins antikythera (overlay port, `AK_REF` in the Metal Module job) |
| harbor case booting a published release | antikythera | harbor is antikythera's |

kythira pins antikythera by SHA in one file, `releases/antikythera.ref`,
which the Metal Module job's `AK_REF` and the release share, so the
image a release builds and the one CI tested are from the same
antikythera commit. Moving it is an ordinary PR.

## Stages

### Resolve

Runs with no secrets. Reads the fleet profile (design "Fleet profiles")
and `releases/antikythera.ref`, checks both commits are on their `main`,
computes `SOURCE_DATE_EPOCH` (the later committer time), reads the
fleet's ledger head to take the next release number (from the store for
production fleets, from GitHub releases for the test fleet), and writes
`release-inputs.json`. Every later job reads its inputs only from that
file.

### Build (twice)

Each build job checks out both repositories at the resolved SHAs, builds
the binaries each image needs with the release defconfig
(`configs/release_defconfig` in each repository: the nightly set plus
metal and the khold/S3 nodes here; antikythera's production options with
`AK_CARDLESS_HOSTS` and `AK_HOST_STORAGE_VM` as the profile says), and
runs the two entry points:

```
antikythera/release/build-images.sh --profile P --epoch E --out OUT/ak
kythira/releases/build-images.sh    --profile P --epoch E --ak-bin AKBIN --out OUT/kythira
```

Both build every image unsigned (`--unsigned` for UKIs) and write
`OUT/*/build-manifest.json`: per image, its kind, service, file, SHA-256,
predicted PCR 11 or 13, and the toolchain identifiers. The khold service
VM image takes `ak-khold` from the antikythera build of the same job, so
a release never mixes antikythera commits.

Both jobs run in the same container image (pinned by digest) so
"reproducible" means "same inputs, different machine", which is the
property that defends against a compromised runner. The compare step
fails on any differing digest and uploads both trees.

### Sign

Runs on a GitHub-hosted runner in environment `image-release-<fleet>`,
which only `main` may use and which requires Clark's approval. It
assumes the fleet's signing role by OIDC and nothing else. For each
image:

1. UKIs: compute the Authenticode digest of the unsigned PE, `kms:Sign`
   it with the db key, and assemble the PKCS#7 `WIN_CERTIFICATE`
   (design "Secure Boot signing"). `sbverify --cert db.pem` must pass.
2. `ak-image-pack --host --kind K [--service S] --image-version N
   --signing-key-id ID --channel C --min-firmware F` on the signed
   bytes (or the built bytes for non-UKI kinds).
3. `kms:Sign` descriptor `[0x00, 0x40)` and release `[0x00, 0x60)` with
   the image key; `ak-image-sign --descriptor D --release R --sig-d SD
   --sig-r SR --pubkey PK` writes them in and verifies with
   antikythera's decoders and helm's signature check.
4. Boot checks (Requirement 6): OVMF with Secure Boot and only `db.pem`
   enrolled (`hull/boot-smoke.sh`, kythira's `uki_boot_check`), then
   again with an unrelated db to see "Access Denied"; service VM,
   helm guest and storage VM images under QEMU/CH with a test frame.

The job's output artifact is `release/`: per image `data`, `manifest`,
`descriptor`, `release`, plus `release-manifest.json`. Signatures are not
secrets; the artifact is ordinary.

Because the sign stage computes every to-be-signed byte from the build
artifact it re-hashed against both builds' manifests, there is no input
through which anyone can ask it to sign arbitrary bytes.

### Publish

Runs in environment `image-publish-<fleet>` on the fleet's runner label
(`bit63` for Clark's lab), with the fleet's store write credential and a
metal operator certificate allowed only `PutImage`. It writes objects in
the order `data`, `manifest`, `descriptor`, `release` per image, then the
ledger entry; an existing object with equal bytes is skipped, with
different bytes is an error. It then calls `PutImage` for each kind metal
boots (`discovery`, `wipe`, `kythira_host`, `service_vm`) with the
expected PCRs. antikythera's kinds are fetched by helm by digest from
the controller's `boot_image`, but metal must still know which hull a
host boots: a `vm_host` image record per release and model carries the
hull's signed `descriptor` and the model profile's digest (`PutImage`
`Descriptor`, `ProfileSha256`; metal-host-lifecycle task 16c-3), from
which the EC2 module signs each host's `boot_image`. The publisher does
not register those yet.

Splitting sign from publish keeps the key-holding job off any machine in
the fleet, and the store-writing job away from any key.

## Signing keys

Clark chose option A on 2026-12-28: AWS KMS keys, signed by CI only
after he approves the run. The other options are kept here for the
record; switching to one would change only the sign stage.

| Option | Keys | Who can release | Trade-off |
|---|---|---|---|
| **A (chosen): AWS KMS** | Non-exportable `ED25519` image keys and `RSA_2048` db key per fleet; key policy allows `kms:Sign` only to the OIDC role of `image-release-<fleet>` | Clark, by approving the environment run | Automatic once approved; CloudTrail logs every signature; depends on AWS reachability to release (not to boot) |
| B: hardware token | YubiKey/Nitrokey HSM at Clark's desk (PIV for RSA, OpenPGP or Nitrokey for Ed25519) | Clark, by running `releases/sign-offline.sh` and uploading signatures | Keys never online; every release needs Clark at the machine; no central log |
| C: key file on a bit63 runner | Software keys on reliant | Anyone who can run the workflow there | Simplest; a runner compromise signs images |

AWS KMS has supported `ED25519` keys since November 2025: `Sign` with
`ED25519_SHA_512` and `MessageType RAW` is pure Ed25519 (RFC 8032), whose
64-byte signatures antikythera's OpenSSL check accepts. Task 3 proves that
against a throwaway key before anything depends on it. Kythira's own KMS
lacks Ed25519 today, and signing with the fleet's own services would make
a fleet's recovery depend on itself, so it is not an option.

## Secure Boot signing

`sbsign` needs the private key in-process. With KMS (option A) the sign
stage instead:

1. computes the PE's Authenticode SHA-256 (`osslsigncode extract-data`
   or a small Python `pefile` routine, task 4), builds the PKCS#7
   `SignerInfo` signed attributes over it,
2. `kms:Sign`s the DER of the signed attributes (`RSASSA_PKCS1_V1_5_SHA_256`),
3. assembles the `SignedData` with the db certificate and attaches it
   (`osslsigncode attach-signature`).

The alternative, `sbsign --engine pkcs11` with an AWS KMS PKCS#11
module, adds a third-party native module to the signing job, so the
detached path is preferred. Either way the test is the same: `sbverify`
passes and OVMF boots it (Requirement 6).

The db certificate is a self-signed X.509 certificate over the KMS
public key, made once per fleet with a long validity (firmware does not
check expiry), and is a fleet profile value. Enrolling it into a host's
`db` is the provisioning path's (antikythera server-provisioning, the
BMC/Redfish Secure Boot setup); this pipeline only signs for it.

## Fleets

A fleet is one set of trust anchors: one controller key set, one image
key set, one db certificate, one storage CA. Clark's lab is one fleet
(`lab`); harbor and CI use a `test` fleet whose keys are created per run
(software Ed25519 and RSA keys in the sign job's memory), so the test
fleet's signatures prove nothing outside the run, and no long-lived test
key exists that could be mistaken for a real one. A production profile
that names a key ID the test profile uses is refused.

Multi-cell deployments sign cell-delegated controller keys (fleet-cells
Requirement 3), but images are regional: one release serves every cell
of a fleet, and the cell boot name (below) is the only per-cell value,
which is why it must not be baked per node.

## Fleet profiles

```
# releases/fleets/test.conf
fleet               test
image-keys          @run              # filled in by the sign stage
db-cert             @run
controller-keys     @run
storage-ca          @run
boot-ca             @run
khold-controller-keys @run
boot-url            https://boot.cell-1.test.invalid/
channels            dev=1 canary=2 stable=3
min-firmware        0
cardless-hosts      on
host-storage-vm     on
retired-key-ids
```

A production profile has the same keys with literal values and lives in
the environment's `FLEET_PROFILE` variable (environment variables are not
public in a public repository); its SHA-256 goes in the ledger. The
parser (task 2) refuses unknown keys, private key PEM headers, and an
`image-keys` without the signing key ID.

The profile maps onto the existing build options and nothing else:
`image-keys` → `AK_HELM_IMAGE_KEYS`; `controller-keys` →
`AK_HULL_CONTROLLER_KEYS` (and `AK_STORAGE_VM_CONTROLLER_KEYS`);
`storage-ca`, `boot-ca` → the builds' `--ca`; `khold-controller-keys` →
the khold service VM's `service.env`; `boot-url` → `--boot-url`;
`cardless-hosts`, `host-storage-vm` → the antikythera options of
`cardless-host-option`.

## Boot URL

A service VM image carries its boot node's URL in `CONFIG_CMDLINE`
(metal task 7c-3), measured into PCR 13, because hull's frame names no
boot node. Today that is one image per boot node. A release must carry a
name that every boot node of the cell answers for (`boot.<cell>.<zone>`,
served by the cell's boot servers behind one certificate name), so the
image is per cell at worst. Removing the per-cell value too needs the
frame or hull to pass a boot name, which is open question 2.

## Release ledger

`v1/releases/<number>` in the fleet's boot store, one JSON object per
release, written once with S3 object lock (governance mode) where the
store supports it and versioning otherwise. The number is the previous
entry's plus one; two concurrent releases are prevented by the
workflow's concurrency group per fleet, and a conditional put
(`If-None-Match: *`) makes a race fail rather than overwrite. The test
fleet's ledger is its GitHub releases `images-test-<number>`, which also
carry the signed images for harbor to fetch.

The audit job (weekly, hosted, read-only role) lists CloudTrail `Sign`
events for each fleet key and matches each to a sign stage's run in the
ledger by time window and count. An unmatched signature fails the job
and is the signal to revoke the key (Requirement 9).

## Testing

- Unit: profile parser; `ak-image-sign` (placement, refusals, verify with
  wrong key); release number and ledger encoding; Authenticode assembly
  against `sbsign` output for the same key (byte-equal signatures for
  RSA PKCS#1 v1.5).
- Pipeline PR run: build A and B, compare, sign with the run's test keys,
  boot checks, no publish (Requirement 10.1).
- Harbor: a case that fetches a test release's objects from its GitHub
  release into a local store served like a cell boot server and boots
  hull, a helm guest and a service VM from it.

## Decisions made building

- **One signer seam, two CLIs.** `releases/kms_sign.py` (spec name
  `kms-sign.py`; underscored so `sb_sign.py` can import it) signs through
  the `aws` CLI or `openssl`, never an SDK, so the sign job needs no
  Python packages. Ed25519 uses `ED25519_SHA_512` with `MessageType RAW`
  (pure Ed25519; descriptors and releases are far under KMS's 4096-byte
  RAW limit); RSA sends the SHA-256 digest (`MessageType DIGEST`). Every
  signature is verified under the key's own public key before use, so a
  wrong key spec or a truncated reply fails at the signer.
- **No `osslsigncode` in the sign stage.** `sb_sign.py` computes the
  Authenticode digest, builds the SpcIndirectDataContent and signed
  attributes exactly as `sbsign` does (contentType, signingTime,
  messageDigest, OpenSSL's S/MIME capabilities), and attaches the
  `WIN_CERTIFICATE` with the PE checksum itself. The signing time is an
  input (`SOURCE_DATE_EPOCH` by default), so a signed UKI is a function of
  its inputs, and the test is byte equality with `sbsign` rather than
  "similar enough". It refuses a certificate that is not the signing
  key's and an image that is already signed.
- **The db certificate is made through the signer too**
  (`releases/make_db_cert.py`): serial from the public key's hash,
  validity to 9999-12-31, so the same key always gives the same
  certificate and the private half never exists outside KMS.
- **Key policies let administrators manage but not sign.** Only the
  fleet's release role may `kms:Sign`; the role may sign only with the
  fleet's two keys (by alias). Provisioning is dry run unless `--apply`.
- **`ak-image-sign` verifies before it writes** and reads the service
  VM marker out of the image itself. The service VM kernel compresses
  its built-in root with zstd (`CONFIG_INITRAMFS_COMPRESSION_ZSTD`), so
  it inflates each zstd frame in the vmlinux that is a newc archive
  (bounded, libzstd linked into the signing tool only) and finds
  `/etc/kythira/service-vm` there. Built without libzstd it refuses
  such an image rather than pass it unchecked.

- **Fleet profiles carry public material only.** Certificates are
  `pem-b64:` values (one line each), and the parser refuses any value
  holding `PRIVATE KEY`, unknown or repeated keys, a signing key that is
  not in `image-keys` or is retired, and test key IDs (`0xFF00` and up)
  outside the test fleet. Only the test fleet may say `@run`: its keys
  are made per run (`make-run-keys`, IDs `0xFF01` image, `0xFF02`
  controller, `0xFF03` khold controller) and substituted by `resolve`,
  whose output carries a digest of the resolved profile that the build
  manifest records.
- **The wipe image is the discovery image.** Both kinds boot the same
  file (discovery wipes when told to), so `build-images.sh` builds it
  once and lists it under both kinds rather than building twice.
- **Reproducible kernels need more than `SOURCE_DATE_EPOCH`.**
  `build-images.sh` also pins `KBUILD_BUILD_TIMESTAMP`, `_USER`, `_HOST`
  and `_VERSION`, which otherwise leak the build machine into
  `/proc/version` and the image digest.
- **One antikythera pin.** `releases/antikythera.ref` replaces the Metal
  Module job's inline `AK_REF`, so the release and the khold service VM
  job can never build against different antikythera trees.

- **One antikythera host image for every server model** (Clark,
  12-28). Today the hull image carries the host's PCI allow-list
  (`/etc/hull/hull.conf`: mailbox, slot ports, SR-IOV boards), the helm
  guest its `helm.conf` and the card image its `--init-extra` lines and
  overlay, all inside the measured image, so an image fits one server
  model. Rather than build one image per model, the per-model
  configuration moves out of the image into a signed record of its own,
  still verified and measured before hull uses it; antikythera specs
  that change first, and task 1 builds one image per kind once it lands.

- **Metal learns three kinds three ways.** `PutImage` takes a role
  (`khold`, `s3_storage`, `vm_host`) and a PCR 11, so the publisher
  registers each Kythira host image by role (name
  `<fleet>-<number>-<role>`, the S3 location under `v1/images/`).
  The discovery and wipe images are metal node settings
  (`KYTHIRA_METAL_DISCOVERY_IMAGE` / `_WIPE_IMAGE`, `<sha256>
  <bucket>/<key>`), not registry entries, so the publisher prints those
  lines for the operator rather than changing a running node. Service
  VM images need no registration: helm fetches them by digest. This
  differs from Requirement 7.3's list (it named all four kinds).
- **The publisher signs its metal calls itself** (SigV4 in the Python
  standard library, checked against AWS's documented example) and uses
  the `aws` CLI for the store, so the publish job needs no Python
  packages either. The ledger entry is the sign stage's `release.json`
  as is; publishing refuses a number that is not the ledger's next and
  accepts the same entry again, so a failed run is re-run, not repaired.

## Open questions

1. Clark alone approves releases today (his 2026-12-28 choice: "CI
   signs after you approve"). Adding a second reviewer for production
   fleets is an environment setting, not a design change.
2. Should the service VM's boot name come from hull's frame, so one
   service VM image serves every cell? That is a frame change in
   antikythera hull-host-agent; not needed for one cell. Recorded as
   metal-host-lifecycle open question 5 (task 11).
3. The hosts' `db` enrollment and `dbx` updates are provisioning's;
   server-provisioning has the Redfish Secure Boot steps for BF2 hosts,
   but metal's Kythira host image hosts have no `db` enrollment step
   yet. Task 11 records it rather than builds it: metal-host-lifecycle
   open question 6.
4. Discovery and wipe are one file (task 2), but `v1/images/<digest>/`
   is keyed by the data's digest, so a `discovery` and a `wipe`
   descriptor for the same file would collide there. Metal boots both
   from its node settings and needs no descriptor, so task 7 packs the
   file once, as `discovery`; if a helm-booted host ever boots the wipe
   kind by descriptor, either the wipe image becomes its own file or
   the store keys descriptors by kind as well. Decide before task 7.
