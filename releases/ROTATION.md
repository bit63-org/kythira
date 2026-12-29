# Rotating and revoking a fleet's release keys

The runbook for `.kiro/specs/image-release-pipeline/` Requirement 9. Each
step that creates, changes or deletes a KMS key or an IAM policy is
Clark's to approve; the scripts here default to a dry run.

A fleet has two kinds of key, both in AWS KMS and usable only by that
fleet's release role:

- **image keys** (Ed25519, 16-bit key IDs): sign the `HostImage`
  descriptors and `HostRelease` records helm and hull check. Hosts know
  them from the fleet profile's `image-keys`, baked into every build.
- **the db key** (RSA 2048): Secure Boot signs the UKIs. Hosts know it
  from its certificate in their UEFI `db`.

## Rotate an image key (two releases)

A host only accepts images signed by a key its running build knows, so a
new key has to be known before it is used.

1. Create the new key with
   `scripts/ci-cloud-credentials/aws/provision-image-release-keys.sh`
   (dry run first; `--apply` after Clark's go) and give it the next key
   ID. Never reuse an ID.
2. **Release N**: add the new key to the profile's `image-keys`; keep
   `signing-key-id` on the old key. Signed with the old key, so every
   host accepts it, and every build it carries knows both keys.
3. Wait until release N runs on every host of the fleet (the
   controller's rollout status shows it).
4. **Release N+1**: set `signing-key-id` to the new key. Hosts running N
   accept it.
5. Retire the old key: add its ID to `retired-key-ids` in a later
   release, so the pipeline refuses to sign with it (`fleet_profile.py`
   and `sign_release.py` both check), then schedule the KMS key's
   deletion.

`test_sign_release.py`'s rotation case does steps 2 and 4 with file keys
and checks that, once the old key is gone from the list, release N no
longer verifies while N+1 does.

## Revoke a leaked image key

The weekly audit (`audit_signs.py`) failing on a signature no release
accounts for is the usual way to learn of a leak.

1. Disable the key in KMS at once (`aws kms disable-key`, Clark), so no
   further signature can be made with it.
2. Cut a release whose profile drops the key from `image-keys` and adds
   it to `retired-key-ids`, signed with another key the hosts already
   know. If the leaked key was the only one, first ship a release that
   adds a new key (signed with the leaked key, before disabling it, or
   by reprovisioning hosts from a trusted build).
3. helm checks the images it stores again before each boot, so after
   that release, images signed only with the dropped key ID stop booting.

## Rotate the db key

1. Create the new RSA key and its certificate with
   `releases/make_db_cert.py` through KMS (the private half never leaves
   KMS). Record the signature it made as an `--extra` audit record.
2. Enroll the new certificate in every host's `db` through the
   provisioning path that enrolls it today, before any image is signed
   with it. Hosts then accept both certificates.
3. Cut a release with the new `db-cert` in the profile; the sign stage
   then signs with the new key.
4. When no host boots an image signed with the old key, revoke it as
   below.

## Revoke a db certificate or particular images

`releases/dbx_entry.py` writes the `EFI_SIGNATURE_LIST` to add to the
hosts' `dbx`:

    releases/dbx_entry.py --owner GUID --cert old-db.pem dbx.esl
    releases/dbx_entry.py --owner GUID --image bad-1.efi --image bad-2.efi dbx.esl

`--cert` revokes everything the certificate signed; `--image` revokes
those images only (their Authenticode digests, as firmware computes
them for the signed image), for a bad image signed with a good key.
Applying the list is an authenticated `dbx` update signed with the
hosts' KEK, through the same provisioning path as `db` enrollment; the
release pipeline never holds the KEK.
