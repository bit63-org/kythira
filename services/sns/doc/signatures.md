# Message signatures

`.kiro/specs/sns-compatible-notifications/` Requirement 7. Kythira signs
every JSON document it delivers (Notification, SubscriptionConfirmation) the
way SNS does, so code that checks SNS signatures can check Kythira's.
`include/kythira/sns/sns_signing.hpp` has the code.

## What is signed

The string to sign is made of the document's members, each written as
`Name\nvalue\n`, in this order:

| Type | Members |
|---|---|
| Notification | Message, MessageId, Subject (when present), Timestamp, TopicArn, Type |
| SubscriptionConfirmation | Message, MessageId, SubscribeURL, Timestamp, Token, TopicArn, Type |

`SignatureVersion` 1 is SHA1withRSA and version 2 is SHA256withRSA, chosen
by the topic's `SignatureVersion` attribute (1 unless it is set). The
signature is base64. Every signed delivery recorded from real SNS
(`tests/evidence/deliveries/`) verifies against this rule in
`sns_signing_test`.

## Where the certificate is

`SigningCertURL` is
`<base>SimpleNotificationService-<id>.pem`. The gateway serves it to
unsigned GETs. `<base>` is the service's public URL (`SNS_ENDPOINT`,
[configuration.md](configuration.md)). Set it to the host
your subscribers can reach. `<id>` is the first 32 hex digits of the
certificate's SHA-256.

## Rotation

The keyring signs with its newest key. When a key is replaced, its
certificate is still served for an overlap of 24 days by default. That is
longer than the longest retry schedule (about 23 days for SQS), so every
message the old key signed can still be checked until its last retry.

A cluster shares its keys through the topic state, sealed under the
forward secret, and rotates them with `SNS_SIGNING_KEY_ROTATE_DAYS`. A
rotated key is served by every front end before any delivery node signs
with it ([configuration.md](configuration.md#signing)).

## Pointing a validator at Kythira

AWS's validators accept a certificate only from `sns.<region>.amazonaws.com`
over HTTPS. A validator that checks Kythira's messages has to accept the
Kythira host instead:

- **PHP**: `aws/aws-php-sns-message-validator` takes a host pattern, as
  `new MessageValidator(null, '/^kythira-sns\.example\.com$/')`.
- **Node.js**: the `sns-validator` package takes a host pattern regular
  expression in its constructor.
- **Java, .NET, Python, Go**: their SNS validators fix the host to AWS's,
  or there is no official validator. Check the signature yourself (about
  twenty lines):
  1. Refuse a `SigningCertURL` that is not HTTPS on your Kythira host.
  2. Fetch the PEM and cache it by URL.
  3. Build the string to sign above.
  4. Verify it with the certificate's public key, using SHA1withRSA or
     SHA256withRSA according to `SignatureVersion`.

CI runs both validators that take a host over Kythira's deliveries
(`tests/validators/run_validators.sh`): `aws/aws-php-sns-message-validator`
1.10.3 and `sns-validator` 0.3.6, each given a pattern for the node's host.
They accept every SubscriptionConfirmation and Notification, signed with
`SignatureVersion` 1 and 2. They refuse a copy with a changed `Message`,
and with their default pattern they refuse the Kythira host.
