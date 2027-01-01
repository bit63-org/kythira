# Configuring khold

## The pieces

| Piece | Where it runs | What it does |
|---|---|---|
| `khold_node` | each storage server (bare metal, or a service VM per Requirement 22) and, in split layouts, gateway servers | hosts stripe group replicas and the gateway function; speaks hold wire v2 (and v1 by translation) |
| `ak-khold` | beside each `khold_node` (antikythera `src/khold/`) | starts `khold_node`, hands it signed layouts, relays its reports to helm, runs the drive self-test |
| khold controller | a Raft group of its own (the controller library in `include/kythira/khold/controller/`) | places volumes, signs layouts, replaces replicas, runs migrations |
| oar-blk initiator | antikythera's compute servers | the guest's network volume; hold wire v1 or v2 |

`khold_node` is `kythira_node` with only the khold module. The same
module also runs inside a `kythira_node` that hosts other services; then
the Raft listener is shared (see `KYTHIRA_KHOLD_RAFT_MEMBERS_ONLY`).

## Settings

`khold_node --help` prints these. `DATA` is the module's data directory
under `KYTHIRA_NODE_DATA_DIR`.

| Variable | Meaning | Default |
|---|---|---|
| `KYTHIRA_NODE_ID` | the antikythera server id; layouts name servers by it | required |
| `KYTHIRA_NODE_TLS_CERT`, `_TLS_KEY`, `_TLS_CA` | the server's storage certificate, its key and the CA; SIGHUP re-reads the certificate | required outside tests |
| `KYTHIRA_NODE_RAFT_PORT` | Raft port; every khold node of a cluster uses the same one, because a member's Raft URL is its layout endpoint at this port | node default |
| `KYTHIRA_KHOLD_ROLES` | `gateway`, `data` or both | `gateway,data` |
| `KYTHIRA_KHOLD_DRIVES` | drive directories, by the drive index layouts use | `DATA/drive0` |
| `KYTHIRA_KHOLD_LAYOUT_DIR` | where `ak-khold` drops signed layouts | `DATA/layouts` |
| `KYTHIRA_KHOLD_REPORT_DIR` | where reports for `ak-khold` go | `DATA/reports` |
| `KYTHIRA_KHOLD_CONTROLLER_KEYS` | `ID:HEX,...` controller Ed25519 public keys; a layout signed by any other key is ignored | none (no layout is accepted) |
| `KYTHIRA_KHOLD_BIND`, `KYTHIRA_KHOLD_PORT` | hold wire listener | `::`, `7460` |
| `KYTHIRA_KHOLD_PEER_PORT_OFFSET` | the peer service listens at the hold port plus this | `1` |
| `KYTHIRA_KHOLD_RAFT_MEMBERS_ONLY` | accept a Raft request only from a member of a group this node hosts, named by its client certificate | on when khold is the only service |
| `KYTHIRA_KHOLD_LAYOUT_SCAN_MS` | layout directory scan period | `200` |
| `KYTHIRA_KHOLD_ELECTION_MIN_MS`, `_ELECTION_MAX_MS` | group election timeouts | `1000`, `2000` |
| `KYTHIRA_KHOLD_HEARTBEAT_MS` | group heartbeat | `100` |
| `KYTHIRA_KHOLD_MEMBER_DEADLINE_MS` | how long a leader waits for a data member before recording it lagging | `1000` |
| `KYTHIRA_KHOLD_RPC_TIMEOUT_MS` | Raft RPC timeout | `500` |
| `KYTHIRA_KHOLD_CLONE_CUT_TIMEOUT_MS` | how long a clone cut's prepare holds acknowledgements for its commit | `100` |
| `KYTHIRA_KHOLD_APPENDS_IN_FLIGHT` | AppendEntries batches a group leader keeps in flight to each follower before the first reply (pipelined replication); `1` sends one and waits | `2` |
| `KYTHIRA_KHOLD_SCRUB` | scrub replicas (`0` turns it off) | `1` |

The layout carries the timings the controller wants (member deadline,
election minimum, resync window); the node's own settings are the
fallback.

Every group runs with the read lease on and the all-in-sync commit rule
(Requirements 7 and 8), and a short InstallSnapshot timeout so a lost
reply does not stall a rebuild.

## Files shared with `ak-khold`

- Layouts: `<layout dir>/<volume as 16 hex digits>.vlay`, the exact
  signed `VolumeLayout` frame, written by temp file and rename. The node
  verifies the signature, that the layout names this server and this
  volume, and applies only epochs newer than the one it has.
- Reports: `<report dir>/<counter>.rpt`, one encoded `proto::Report`
  each (group status, capacity, group faults), written by temp file and
  rename. `ak-khold` reads them in name order, deletes them, stamps the
  slot and relays them to helm.
- The certificate: `ak-khold` keeps the server's storage certificate and
  key in the files its `--cert` and `--key` name, and the node reads the
  same files: point `KYTHIRA_NODE_TLS_CERT` and `KYTHIRA_NODE_TLS_KEY`
  (in the environment `ak-khold` passes on to its child) at them. After
  `ak-khold` installs a new certificate it sends the node SIGHUP, which
  re-reads it. SIGTERM stops the node.
- `ak-khold` launches the node from the arguments after its `--`; the
  node's settings come from the environment, so `khold_node` alone (no
  arguments) is the usual command there.

## Ports and certificates

| Port | Who connects | Authentication |
|---|---|---|
| hold port (7460) | initiators, gateways, other members' forward links | TLS 1.3, client certificate required; the peer's server id is the certificate's `urn:antikythera:server:<id>` URI SAN |
| hold port + 1 | other members (probes, range copies, suspect reports) | mutual TLS; answered for any certificate-verified server, copies and suspect relays only for servers the layout allows |
| Raft port | other members | mutual TLS; members only when `KYTHIRA_KHOLD_RAFT_MEMBERS_ONLY` is on |

Who may open a hold session (Requirement 16.2): an initiator whose server
the layout attaches, a gateway the layout names, or a member of the
volume's groups. A copier (mirror migrations) may read and send
`hydrate` writes, and only while the layout carries mirror flags.

## Roles

- `data,gateway` on every member is the **co-located** layout: the
  initiator talks to each group's leader directly and follows
  `REDIRECT`s.
- `gateway` alone on one or more servers and `data` on the members is
  the **split** layout: the initiator talks only to gateways, which
  forward each part to the group's leader over pipelined internal
  sessions.

A volume moves between the two by a new layout (see
[migrations.md](migrations.md)); no restart is needed.

## Test clusters

`services/khold/docker/cluster/run.sh BIN_DIR MODE` runs `khold_node`
containers and `khold_testctl` under Docker or rootless Podman
(`KYTHIRA_CONTAINER_RUNTIME`). `khold_testctl` stands in for the
controller and `ak-khold`: `keygen`, `pki-ca`, `pki-issue`, `layout`
(signs layouts per member, `--notify` to signal a node), `load`,
`bench`, and `controller`, which runs the controller library itself for
one volume (`run.sh BIN controller`).
