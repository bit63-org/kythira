# KMS independent layers

The KMS has three layers. Every node runs all three unless
`KYTHIRA_KMS_ROLES` says otherwise, and every split layout can move back to
co-located (and forward again) on a running KMS. This page covers which
layer holds which secret, how to size each layer, and how to move between
layouts. `doc/kms.md` ("Layouts") is the reference for each variable; the
design is `.kiro/specs/kms-independent-layers/`.

```
 AWS CLI / SDK / Encryption SDK          Kinesis, DynamoDB
        | HTTPS, SigV4                    | kms.client (in process beside a
        v                                 | front end, else HTTPS)
 gateway    framing, limits, SigV4        |
        | POST /v1/kms/front-end/call     v
        v
 front end  authorization, handlers, quotas, job lease,
            HSM PIN --- PKCS#11 ---> HSM (its own layers)
        | /v1/kms/catalog/* (read-index reads, proposals)
        v
 data       the catalog group: keys, versions, aliases, policies,
            grants, tags, job state, the job lease record
```

| Role | Runs | Answers |
|---|---|---|
| `gateway` | the AWS API listener; a gateway without `front_end` hands each call to a front end in `KYTHIRA_KMS_FRONT_END_URLS` | AWS clients |
| `front_end` | the handlers, `kms.client`, quotas, and the key jobs while it holds the job lease | its own gateway, lone gateways, co-located Kinesis and DynamoDB |
| `data` | a catalog replica and vote; the forwarding and membership routes | front ends without a replica |

## Secrets by layer

No layer holds key material: backing keys are generated in the HSM and
never leave it. The KMS keeps only their handles in the catalog.

| Secret | Gateway | Front end | Data |
|---|---|---|---|
| Backing key material | never | never: the HSM encrypts, decrypts, signs and wraps | never |
| HSM token PIN (`KYTHIRA_KMS_PIN_FILE`) | refused at start | read at start, held for the HSM session | refused at start |
| HSM client (the PKCS#11 module, and for `libkythira_pkcs11.so` its client certificate) | never loaded | loaded | never loaded |
| Plaintexts and data keys in requests and answers | in memory for the call it relays | in memory for the call it serves | never sent to it |
| Access-key secrets (`KYTHIRA_KMS_STATIC_KEYS_FILE`, or IAM's with `KYTHIRA_KMS_AUTH=iam`) | used to verify SigV4 | read: the static roles authorize calls | read, unused (see below) |
| Node certificate and key (`KYTHIRA_NODE_TLS_*`) | yes | yes | yes |
| On disk | the audit log if `KYTHIRA_KMS_AUDIT` is a file (encryption context keys, never values) | the same | the catalog: metadata only, no plaintext, no ciphertext |

The PIN rule is enforced, not a convention: a node without `front_end`
refuses to start when `KYTHIRA_KMS_PIN_FILE` is set and never loads a
PKCS#11 module, and its ready line has no `pkcs11=` field.

Every KMS node reads the access-key secrets today, whatever its roles. With
`KYTHIRA_KMS_AUTH=static` or `both` each node needs
`KYTHIRA_KMS_STATIC_KEYS_FILE`; with `iam` or `both` each node needs the
IAM module co-located. A data node never verifies a signature or
authorizes a call, so it does not use them. Keeping them off data nodes is
a follow-up; until then, protect a data node's copy as you would a
gateway's.

`kms_node_cluster_test`'s `no_plaintext_anywhere_and_no_pin_off_the_front_ends`
checks this with every layer on its own node. It runs `Encrypt`,
`Decrypt` and `GenerateDataKey` through a lone gateway, stops every
member, then searches each member's directory:

- No plaintext the KMS was given and no data key it handed out appears in
  any member's files (front ends included), raw or in base64.
- The PIN appears in no file on the gateway or the data nodes.

As a positive control, the key's description is found in the data nodes'
files, which shows the scan reads the catalog. `hsm_chaos_test`'s
`encrypted_services_in_kythira_node` makes the same plaintext check in
containers on a co-located layout.

## Sizing

- **Data nodes.** The catalog is one Raft group, so add data nodes for
  fault tolerance, not throughput: three tolerate one loss, five tolerate
  two. Use an odd number. A key's record is small (identifiers, state, a
  policy of up to 32 KB, grants and tags), so disk and memory grow with
  keys, policies and grants, not with request rate. Every request costs a
  read-index round trip to the catalog leader. That makes the leader's CPU
  and its network latency to the front ends the ceiling. Place data nodes close to the front ends, or
  set `KYTHIRA_KMS_BOUNDED_STALENESS_MS` on the front ends to trade
  freshness for fewer round trips.
- **Front ends.** Front ends scale with the cryptographic request rate.
  Each call is one HSM operation, so HSM throughput is usually the limit
  before front-end CPU is. Run at least two: the job lease then survives
  the loss of one, and gateways have somewhere to send calls while one
  restarts. Quotas are AWS's per-account rates divided over the live front
  ends, so adding front ends spreads an account's quota; it does not raise
  it.
- **Gateways.** Gateways hold no state and do TLS, request framing and
  SigV4 verification. Scale them by connection count and CPU behind DNS or
  a load balancer, and run at least two. Each lists every front end in
  `KYTHIRA_KMS_FRONT_END_URLS`. A front end it cannot reach is skipped,
  and a call is retried on another only when it cannot have run.

## Migration runbook

Every step works in both directions. Stopping between steps leaves a
working KMS, and reversing from there is the same steps backwards.
`kms_node_migration_test` moves a running cluster along each path both
ways under a workload, including stopping midway and reversing. After
every step it checks that:

- no committed key or description is lost;
- old ciphertexts still decrypt;
- a disabled key stays refused.

Before each step, confirm the catalog has a leader (`kythira_kms_leader`
on some data node). After each step, confirm the ready lines and metrics
named in the step.

### Co-located to split

1. **Add front ends.** Start each new front end with
   `KYTHIRA_KMS_ROLES=front_end` (or `gateway,front_end`). It needs its PIN
   file and HSM access, and `KYTHIRA_KMS_API_URLS` listing the data nodes.
   Add its certificate identity to `KYTHIRA_KMS_PEER_IDENTITIES` on every
   data node, restarting those one at a time. Its ready line says
   `data_nodes=N`.
2. **Add gateways.** Start each lone gateway with
   `KYTHIRA_KMS_ROLES=gateway` and `KYTHIRA_KMS_FRONT_END_URLS` listing
   every front end. Then move clients to the gateways in DNS or the load
   balancer. Its ready line says `roles=gateway data_nodes=N front_ends=M`.
   On the front ends, `kythira_kms_front_ends_live` should reach the front
   end count.
3. **Drop the co-located front ends and gateways.** Restart the old
   members one at a time with `KYTHIRA_KMS_ROLES=data`, with
   `KYTHIRA_KMS_PIN_FILE` unset (a data node refuses it). A member that
   holds the job lease releases it as it stops, and a front end takes it at
   its next pass. Afterwards `kythira_kms_job_lease_holder` is 1 on a front
   end only, and no data node's ready line has `pkcs11=`.
4. **Move the catalog's seats (optional).** To put the data layer on other
   machines, do it one seat at a time:
   - Start each new data node outside `KYTHIRA_KMS_VOTERS`.
   - `POST /v1/kms/membership/evacuate` with
     `{"node":"<old>","targets":["<new>"],"replicas":3}`.
   - Wait for `"done":true`.
   - `POST /v1/kms/membership/release` on the evacuee, then restart it
     with its new roles straight away.

   `doc/kms.md` ("Moving between layouts") gives each call's details.
   `kythira_kms_catalog_voters` on each data node shows the seats move.

### Split to co-located

Run the same steps backwards:

1. Move seats back to the nodes that will be co-located, if step 4 moved
   them away. A node that left joins again as a learner: it is outside
   the voters and its `catalog-left` marker records the leave. List every
   node that will take a seat back in the `KYTHIRA_KMS_API_URLS` of each
   node you restart with `data`, including those not moved yet: once one
   of them leads, a data node without its URL fails every request with
   DependencyTimeoutException.
2. Restart those nodes one at a time with all three roles, a PIN file and
   HSM access.
3. Move clients back to their gateways.
4. Stop the lone gateways and front ends; a stopping lease holder hands
   the jobs over.
5. Remove the departed front ends' identities from
   `KYTHIRA_KMS_PEER_IDENTITIES` and from `KYTHIRA_KMS_FRONT_END_URLS`.

### Consumers

Kinesis and DynamoDB use `kms.client`, which only a node with the KMS front
end publishes. Before step 3 removes a co-located front end from a node
that also runs Kinesis or DynamoDB, point those consumers at a front end
over HTTPS (`KINESIS_KMS_ENDPOINT`, `KYTHIRA_DYNAMODB_KMS_ENDPOINT`),
signing as a principal the front ends list in
`KYTHIRA_KMS_TRUSTED_SERVICES`. Without one, a consumer beside a KMS with
no front end refuses to start and names `KYTHIRA_KMS_ROLES`. Going back,
drop the endpoint once the node runs a front end again.
