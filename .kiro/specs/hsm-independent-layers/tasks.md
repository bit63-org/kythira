# Implementation Plan

Builds on `.kiro/specs/virtual-hsm/` (tasks 6 and 8 done first). The shared
core pieces (layer identity, route cache) come from
`.kiro/specs/kinesis-independent-layers/`; a task that needs one first
builds it to that spec's design. Each task is one PR unless noted.

- [x] 1. Roles and validation
  - `KYTHIRA_HSM_ROLES`; no vault, unseal or share without `crypto`; no
    engine or groups without `store`; start-time validation
  - Role set, per-layer plan and start-time check in `hsm_roles.hpp`
    (done)
  - `hsm_config` and `hsm_module`: store-only members, endpoint-only
    relays, `KYTHIRA_HSM_STORE_CLIENTS`, `KYTHIRA_HSM_CRYPTO_URLS` for
    share delivery and node unseal to the crypto member list (done)
  - A crypto node without `store` running over `remote_hsm_store`, its
    operator API through `remote_admin_host`, and a relay health check
    that asks whether each crypto node is unsealed rather than only
    reachable (done)
  - _Requirements: 1.1, 2.1-2.5_

- [x] 2. Crypto member list
  - Catalog field and admin commands; co-located clusters seed it from
    the store members; node unseal checks it and the `crypto` role; init
    and rekey hand shares to crypto members only; removal completes with a
    rekey in `hsm_ctl` and the admin API
  - _Requirements: 1.2, 5.1-5.5, 7.2_

- [x] 3. Remote store with seal-carrying barriers
  - `remote_hsm_store` over an extended `hsm_peer` store API; reads with
    the barrier; seal state on every answer and an idle watch; proposals
    without onward forwarding
  - Session-layer tests over the remote store, including a seal and a
    destroy committed between two uses
  - _Requirements: 3.1-3.4, 4.1-4.4, 7.1_

- [x] 4. Endpoint relay
  - L4 relay role: pin to an unsealed, healthy crypto node, drain, close on
    crypto failure; `libkythira_pkcs11` reconnect test through it
  - Relay core in `endpoint_relay.hpp`; starting it as the `endpoint` role
    of `hsm_node` lands with task 1's roles wiring
  - _Requirements: 6.1-6.5_

- [x] 5. Consumers in split layouts
  - `hsm.client` only from crypto nodes; KMS, CA, Kinesis and IAM tests
    against co-located and remote crypto nodes
  - `hsm_role_plan::publishes_in_process_client` gates `hsm.session_layer`
    and `hsm.pkcs11` (checked for every role set); `hsm_split_consumers_test`
    runs the consumer scenario of core's wrapper (CA root on the token,
    OIDC RS256/ES256 JWS, RSA-OAEP and envelope data keys as Kinesis and
    the KMS seal them) against three store-only members, a crypto-only
    node and an endpoint: through the endpoint, on the crypto node's
    listener, and on a crypto layer in the consumer's process over the
    store API (done)
  - _Requirements: 8.1, 8.2, 10.1_

- [x] 6. Migration path tests
  - One test per path in both directions under a sign/decrypt and
    key-administration workload: store split off and back, crypto split
    off and back (with rekey), endpoint added and removed, and the whole
    path both ways with a stop and reversal midway; each checks
    Requirement 9.4 and that no share reached a non-crypto node
    (`hsm_layer_migration_test`, done)
  - docker-chaos scenario of the full path both ways with kills of each
    layer and a seal mid-path, Docker and rootless Podman
    (`tests/docker/hsm_layers_chaos_test.cpp` over
    `docker/hsm-layers-compose.yml`, done)
  - Store moves first, since the paths need them: `store_move.hpp` (learner,
    promote, leadership handover, removal, one step per call on the
    group's leader), `basic_hsm_host::move_store` over the catalog then
    every token group, the members-only `/v1/peer/move-step/<group>`
    route, `POST /v1/store-members/move` and `GET /v1/store-members`,
    `KYTHIRA_HSM_VOTERS` so a store node joins as a learner, and token
    groups placed on the catalog's current members (done)
  - _Requirements: 9.1-9.4, 10.2, 10.3_

- [x] 7. Per-role plaintext scan
  - Scan store and endpoint nodes after every split-layout test run
    (`tests/hsm_role_scan.hpp`, at the end of `hsm_split_consumers_test`,
    `hsm_layer_migration_test` and the split cases of
    `hsm_node_cluster_test`)
  - _Requirements: 10.4_

- [x] 8. Interoperability with AWS CloudHSM
  - Dispatch-only real-cloud bundle (repo-variable switch): a CloudHSM
    cluster with one HSM; the consumer suite through
    `kythira::pkcs11::module` against CloudHSM's PKCS#11 library and
    against the split virtual HSM, differing only in configuration;
    cross-verification of signatures with exported public keys
  - Each run needs Clark's go, reports the HSM-hours billed, and deletes
    the cluster and its backups
  - Done as a bundle: `tests/hsm_cloudhsm_interop_test.cpp`,
    `scripts/hsm-cloudhsm/` (provision, run, teardown with the HSM-hours
    in the job summary), `.github/workflows/hsm-cloudhsm-interop.yml` and
    the `cloudhsm-interop` policy bundle. Checked locally with SoftHSM2
    standing in for CloudHSM; not yet run against CloudHSM (needs Clark's
    go and the bundle on the CI role)
  - Spend deferred (Clark, December 1, 2026): billed by the hour while
    provisioned, so not scheduled until every other task in this spec
    is done and the run happens once. Each run still needs Clark's go
  - _Requirements: 10.5_

- [x] 9. Documentation
  - Exposure-by-role table, crypto member list, rekey on removal, runbook
    (`services/hsm/README.md` "Independent layers", `doc/hsm.md`
    "Splitting the layers", and `hsm_ctl store-members [move]`, done)
  - _Requirements: 11.1_
