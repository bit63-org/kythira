# SDK message validators

`run_validators.sh` checks that the validators AWS publishes accept
Kythira's signatures once they are pointed at Kythira's host, as
[doc/signatures.md](../../doc/signatures.md#pointing-a-validator-at-kythira)
describes (`.kiro/specs/sns-compatible-notifications/` task 12,
Requirement 12.4). It needs no AWS account.

1. It makes a throwaway CA and a certificate for `localhost`, and starts
   `$SNS_NODE` with TLS and `SNS_ENDPOINT=https://localhost:PORT`. The
   validators insist on an HTTPS `SigningCertURL`.
2. `collect.py` subscribes a local HTTP endpoint to two topics, one
   signing with `SignatureVersion` 1 and one with 2. It confirms both
   with the delivered tokens and publishes three messages to each:
   plain, with a subject, and with `MessageStructure` json. It keeps the
   eight signed bodies it receives.
3. Each validator checks every body. It fetches the certificate itself,
   trusting the test CA (`openssl.cafile` for PHP, `NODE_EXTRA_CA_CERTS`
   for Node).

| Validator | Version | Host setting |
|---|---|---|
| `aws/aws-php-sns-message-validator` | 1.10.3 (`php/composer.lock`) | `new MessageValidator(null, '/^localhost(:PORT)?$/')` |
| `sns-validator` (Node.js) | 0.3.6 (`js/package-lock.json`) | `new MessageValidator(/^localhost(:PORT)?$/)` |

For each body, three checks must hold:
- it validates;
- a copy with a changed `Message` does not;
- a validator left with AWS's default host pattern refuses it.

```
(cd php && composer install) && (cd js && npm ci)
SNS_NODE=.../sns_node SUITE_PYTHON=.../python run_validators.sh
```

`SUITE_PYTHON` needs boto3 (`../evidence/requirements.txt`).
