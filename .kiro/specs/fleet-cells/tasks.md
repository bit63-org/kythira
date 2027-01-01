# Implementation Plan

Each task is one PR unless noted. Tasks marked **(antikythera)** land in
`bit63-org/antikythera`; the rest land here. Cells build on the EC2
module (`ec2-compatible-api`) and on `ec2-controller-scale` (streams,
capacity index, silence tracker); antikythera's `fleet-scale-networking`
provides the network side. The boot tasks follow the provisioning specs
(kythira `metal-host-lifecycle`, antikythera `server-provisioning`) once
they land.

Order: 1-2 first (the cell model and its one-cell default); 3-4 for keys
and certificates; 5-7 for routing, placement and VPCs; 8 for edge; 9-10
for boot; 11 for image caching; 12 for telemetry; 13 for rollouts; 14-15
for live update; 16-17 for lifecycle; 18 closes.

## Tasks

- [ ] 1. Cell model: `cell_id` in server records and provisioning
  identity, cell-scoped group kinds, the one-cell default (`cell_id` 0)
  with regional and cell roles in the same processes; no behaviour change
  for existing deployments. _Requirements: 1.1, 1.2, 1.5_
  - Library half in `services/ec2/include/kythira/ec2/ec2_cells.hpp`
    (tests `ec2_cells_test`, registered in `services/ec2/cells/`): role
    sets, group scope (catalog, account, network regional; server,
    volume per cell), the cell in bits 24-47 of a cell group's index so
    cell 0's group IDs are unchanged, and `manages_server`. Server
    records already carry `cell` in their failure domain, and
    antikythera's provisioning frame v2 already carries `cell_id`.
  - Left for the wiring PR (after the data layer PRs move
    `ec2_module.hpp`): `KYTHIRA_EC2_ROLES` and `EC2_CELL_ID` in ec2_node
    (draft kept with the PR), hosting only the placement's groups,
    `RegisterServer` refusing another cell's server.

- [ ] 2. Regional layer split: regional and cell role sets for the EC2
  module (independent-layers style, `KYTHIRA_EC2_ROLES`), ID blocks
  granted to cells, the `id_range → cell` map, front-end routing by ID and
  parallel describe fan-out; cells keep running with the regional layer
  down. _Requirements: 2.1-2.4_
  - Library half: the cell directory (`cell_directory_state_machine`,
    regional; an ID in no granted range is cell 0's, so IDs from before
    cells route unchanged), `cell_id_supply` (a cell's cached blocks,
    taken while the regional layer is down), and
    `ec2_cell_routing.hpp`'s `cell_dispatcher` behind the front end's
    new `set_router` / `handle_routed`: by-ID split and merge, describe
    fan-out in parallel, paging cell by cell with sealed tokens, tags
    split between cells and the region, `InvalidVolume.ZoneMismatch`
    for a cross-cell attach, `Unavailable` for a down cell. Snapshots
    and images stay regional (any cell restores or launches from them).
  - Left for the wiring PR: the directory as a part of the catalog
    group, the cells' internal listener for routed calls (mutual TLS,
    like the forward path), and the regional-down test in ec2_node.

- [ ] 3. **(antikythera)** `CellKeyCertificate` and `CellKeyRevocations`
  codecs with vectors and fuzz targets; hull's key table with root and
  certified keys and the per-cell acceptance rule; helm pushing
  certificates to hull and roles. _Requirements: 5.1, 5.2, 5.4_

- [ ] 4. Cell signers and CA hierarchy: per-cell signer with a
  certified KMS key, the regional network key, rotation and revocation
  workflows; root and per-cell intermediates in the Kythira CA, leaf
  lifetimes, storage-role key rotation; migration from the single key
  table to delegated keys and back with servers running.
  _Requirements: 5.3-5.5, 6.1-6.4_
  - Built (cell keys, library half): `ec2_cell_keys.hpp`, the regional
    registry of cell key certificates (certify, then the root signature
    in a second command, checked against the root's public half; key IDs
    never reused; each cell's signer: root, certified or halted), the
    root-signed `CellKeyRevocations` list (at most 1,024 unexpired
    entries, pruned as they expire), `sign_cell_key_work` for the leader
    and `plan_cell_key_rotation` (certify, sign, push, switch, wait,
    retire), which also moves a one-cell deployment to delegated keys
    and back; `ec2_cell_keys_test`.
  - Left: the registry as a catalog group part with link records 40 and
    41 sent to helm, and the cell signer signing with its certified key
    (both wait for the EC2 data layer in `ec2_node`).
  - Built (CA half, library): `ec2_cell_ca.hpp`, an intermediate per
    cell and purpose (server mTLS, storage role, network role, VTEP)
    under the regional root; every intermediate and leaf carries
    `<arc>.<purpose>` and `<arc>.<purpose>.<cell>` policies and a
    `urn:kythira:ec2:cell:<cell>:<purpose>` URI; `verify_cell_peer`
    requires the verifier's own cell for server mTLS and storage roles
    and any cell for network roles and VTEPs; lifetimes 7 d / 3 d / 24 h,
    renewal at a third left, storage role keys replaced on the renewal
    at or after 30 days; `ec2_cell_ca_test`.
  - Left (CA half): issuing from the cells' own CA instances and the
    holders (helm, the storage and network roles) renewing with
    `plan_leaf_renewal`, which wait for cells in `ec2_node`.

- [ ] 5. Cell router: `CellSummary` publishing, scoring, ordered
  candidates with hand-back, ClientToken binding, placement-group rules,
  account spread across cells first. _Requirements: 3.1-3.5_
  - Library half in `ec2_cell_router.hpp` (test `ec2_cell_router_test`):
    `cell_summary` (per family and spine: servers by whole-core band
    1-128, free pages, servers with room, reservation rate; free volume
    bytes) with its codec; `cell_router` keeps the newest per cell,
    drops a cell after 30 s of silence, fits by band and pages, orders
    by the account's instances then room over (reservation rate + this
    router's picks in the last 10 s); `launch` binds the ClientToken
    before asking, hands back only on `InsufficientInstanceCapacity` /
    `InsufficientVolumeCapacity` and keeps the binding on any other
    answer; a cluster group is bound to the cell of its first launch.
    The dispatcher's new `_launch` hook runs RunInstances and
    CreateVolume through it (`cell_launch_hook`).
  - Left: cells publishing summaries from their capacity index
    (ec2-controller-scale task 9), the token and group bindings in
    ClientToken groups (its task 8) and EC2 placement groups, and the
    in-cell placement after the pick (EC2 task 13).

- [ ] 6. Two-level placement: router then the cell's capacity index; an
  instance's volumes placed in its cell. _Requirements: 1.3, 3.2_

- [ ] 7. VPCs across cells: NIC changes from cells to the regional
  network group, per-cell fan-out of stream references, each cell's frame
  store fetching once, `lookup` eligibility for many-cell VPCs; a test
  with one cell down and its NICs kept. _Requirements: 4.1-4.4_

- [ ] 8. Edge groups per cell: regional prefix plan record, per-cell edge
  groups, EIP allocation from the cell's prefixes, cross-cell moves.
  _Requirements: 7.1, 7.2_

- [ ] 9. **(antikythera)** Host images as `AKIMAGE`: `ak-image-pack --host`
  for UKI plus root, the signed `HostRelease` record, and helm's fetch
  path (option A, Clark 2026-12-01): release, manifest and every chunk
  checked as they arrive from rack caches and cell boot servers, then
  handed to the profile's boot delivery (HTTP Boot on a BlueField-2,
  the boot function elsewhere). No host-side boot loader.
  _Requirements: 8.1_
  - In antikythera #232 (record, packing), #233 (helm's chunked fetch,
    `boot-cache`) and #234 (HTTP Boot from ak-helm).

- [ ] 10. Cell boot servers and rack boot caches: the boot store helm
  fetches from (release, manifest, ranged data GETs), read-through rack
  caches with miss coalescing, DHCP relay and proxyDHCP for hosts
  without helm; seed boots only cell control planes; boot-storm harness
  and the 15-minute measurement. _Requirements: 8.2-8.5, 13.4_

- [ ] 11. Chunk cache: per-cell Range-GET cache keyed by manifest and
  chunk, miss coalescing, popular-image pre-warm, snapshot hydration
  through it; **(antikythera)** oar-blk cache endpoints with fallback.
  _Requirements: 9.1-9.5_

- [ ] 12. Telemetry: OTLP protobuf encoding in the exporter, per-cell
  collectors and regional rollups, series budgets, on-demand full logs;
  **(antikythera)** helm and board pre-aggregation.
  _Requirements: 10.1-10.5_
  - Built (collectors, Requirement 10.1): stock OpenTelemetry Collector
    configs, `docker/otel-collector/cell-collector-config.yaml` (full
    detail to the cell's backend; to the region, per-server identity
    removed, times aligned to a 30 s grain and equal series summed, plus
    error logs) and `regional-collector-config.yaml`;
    `docker/otlp-cell-rollup-compose.yml` with
    `tests/docker_chaos/otlp_cell_rollup_test.cpp`
    (`docker-otlp-cell-rollup-tests`).
  - Left: deploying a collector per cell and pointing fleet services at
    it (with cells in `ec2_node`), on-demand full logs (Requirement
    10.5), and the antikythera pre-aggregation (10.3).

- [ ] 13. Release controller: waves with bake times and alarm stops,
  resume and reverse; per-server frame version canaries.
  _Requirements: 11.1-11.4_

- [ ] 14. **(antikythera)** hull `LIVE_UPDATE`: pause, handover area,
  kexec, resume, VFIO kept bound; pause measured. _Requirements: 12.1_
  (tikhov for the nested-KVM test)

- [ ] 15. Live update in rollouts: controller workflow, fallback to drain
  and scheduled events, per-server path and pause reporting.
  _Requirements: 12.2, 12.3_

- [ ] 16. Cell lifecycle: create, move a server, retire; split and merge
  with instances running, tested both ways in the multi-cell
  `ec2_sim_fleet` and docker-chaos. _Requirements: 13.1, 13.2_

- [ ] 17. Isolation tests: a cell control plane killed with other cells
  and every data plane checked; the regional layer killed with cells
  placing in-cell. _Requirements: 13.3_

- [ ] 18. Harbor end to end (tikhov, Clark's go): two nested cells, a
  cross-cell VPC, a live update with a running guest; results recorded.
  _Requirements: 13.4_
