# Encryption

`.kiro/specs/s3-compatible-storage/` Requirements 11 and 18.1. The code is
`include/kythira/s3/s3_encryption.hpp`, `s3_chunk_cipher.hpp` and
`s3_kms_provider.hpp`.

## Every object is encrypted at rest

As on S3 since January 2023, every new object is encrypted: with what the
request asks for (`x-amz-server-side-encryption`, or the SSE-C headers),
else the bucket's default encryption (`PutBucketEncryption`), else SSE-S3.
Each object gets its own 256-bit data key, and the front end seals each
chunk under it with AES-256-GCM before the chunk leaves it, so the blob
stores, the internal network and the index never hold plaintext bytes or a
key that opens anything on its own. The data key is stored only wrapped,
in the version's private metadata.

Nonces are derived from the chunk's contents under the data key (an HMAC
of the plaintext), so the same bytes written twice under one data key seal
to the same chunk and are stored once; across data keys, and so across
objects, nothing deduplicates.

## The three kinds

- **SSE-S3** (`AES256`). The data key is wrapped by the node's S3-managed
  key, derived from the passphrase in `KYTHIRA_S3_SSE_PASSPHRASE_FILE`
  (key id `kythira/s3`). Every node that runs the front end needs the same
  passphrase. **A node without one stores SSE-S3 objects unencrypted** and
  returns no `x-amz-server-side-encryption` header for them, so clients
  can see it; that is for development and tests only.
- **SSE-KMS** (`aws:kms`). The data key comes from `GenerateDataKey` on the
  request's key, the bucket default's, or `alias/aws/s3`, with the
  encryption context `{"aws:s3:arn": "arn:aws:s3:::bucket/key"}` plus the
  caller's own context. Every read asks the KMS to `Decrypt` as the reading
  caller, so a caller without `kms:Decrypt` on the key cannot read the
  object, and anonymous callers never can. The KMS is Kythira's KMS or AWS
  KMS (`KYTHIRA_S3_SERVICE_ENDPOINTS` `kms=`, else AWS's regional endpoint),
  reached with the outbound credentials; without those, SSE-KMS requests
  are refused. A Kythira KMS sees each call as the end caller through S3
  (`kms:ViaService`); AWS KMS sees the node's own identity.
- **Bucket keys** (`BucketKeyEnabled`) cut KMS calls: a bucket-level key
  from the KMS, kept in memory for a while, wraps each object's random data
  key locally. Writes make one KMS call per bucket key instead of one per
  object.
- **SSE-C**. The caller's key is the data key and is never stored, only a
  salted HMAC-SHA256 of it, so a later request with another key is refused
  before any chunk is read. SSE-C requests must come over TLS.

DSSE-KMS (`aws:kms:dsse`) answers `NotImplemented`.

## Changing an object's encryption

`UpdateObjectEncryption` (`PUT /bucket/key?encryption`) moves an SSE-S3
or SSE-KMS object, or one version of it, to SSE-KMS under another key,
with or without a bucket key, without touching its bytes. It opens the
object's data key as the caller (`kms:Decrypt` on the old key) and wraps
it again under the new key (`kms:Encrypt`, or `kms:GenerateDataKey` for a
bucket key), then swaps the stored wrapped key in one index entry. ETag,
checksums, storage class and modification time stay as they were, and
reads from then on need only the new key: revoking the old one afterwards
loses nothing. As on S3, the new key must be a full key ARN in the bucket
owner's account, the target is always SSE-KMS, and unencrypted, SSE-C and
DSSE-KMS objects are refused, as are versions under a legal hold or any
retention. The call needs `s3:UpdateObjectEncryption`, and the KMS needs
the provider to support `Encrypt` (Kythira's KMS and AWS KMS both do).

## Copies, replication and the archive tier

A copy re-encrypts when the destination's keys differ from the source's.
Replication opens SSE-S3 and SSE-KMS objects with the service's keys and
sends plaintext over TLS to the destination, which encrypts under its own
settings; SSE-KMS objects replicate only where the rule opts into
`SseKmsEncryptedObjects`, and SSE-C objects never replicate, since the
service cannot read them.

## Operating it

- Keep the SSE-S3 passphrase as you keep a root key: losing it loses every
  SSE-S3 object, and anyone with it and the blob stores can read them.
  There is no rotation of the S3-managed key yet; an object's data key is
  wrapped once, when it is written.
- An AWS KMS key used for SSE-KMS must allow the node's outbound identity
  `kms:GenerateDataKey` and `kms:Decrypt`. Disabling or deleting the key
  makes its objects unreadable, as on S3.
- Internal traffic is mutual TLS whatever the encryption: the encryption
  at rest above is about what a disk or a blob node holds.
