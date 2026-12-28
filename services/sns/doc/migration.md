# Moving between layouts

Every layer of `sns_node` can run co-located or on its own nodes
([configuration.md](configuration.md#layers), [layers.md](layers.md)).
This page is the runbook for moving a running cluster from one layout to
another and back, without stopping it
(`.kiro/specs/sns-compatible-notifications/` Requirements 11 and 13.1).

During every step below:

- no acknowledged publish is lost, and every one reaches every matching
  subscription at least once;
- FIFO order per message group and deduplication hold;
- retry schedules and dead-letter queues carry on where they stood;
- subscription and unsubscribe links, and the signing certificates
  notifications name, keep working.

The whole path, co-located to split and back with one node of every layer
killed on the way, and a path stopped halfway and reversed, runs in
containers under Docker and rootless Podman (`../tests/docker/`, the
`docker-sns-node-tests` target and the SNS Module workflow's container
job), with standard and FIFO publishers and SQS and HTTP subscribers
throughout.

Before starting, every node needs the same `SNS_FORWARD_SECRET` (it signs
the calls between layers and shares the signing key), and every node's
`SNS_ENDPOINT` should name the address clients and subscribers reach the
gateways at, which does not change during the move.

## Stateless layers: start, point, stop

Gateways, front ends and delivery nodes hold no topic state. To move one,
start its replacement, point the layer above at it, then stop the old one.

- **Gateways.** Start them with `KYTHIRA_SNS_ROLES=gateway` and
  `SNS_FRONT_END_ENDPOINTS`, add them to the load balancer, then take the
  old ones out. A call in flight on a gateway that stops fails, and SDKs
  retry it.
- **Front ends.** Start them with `KYTHIRA_SNS_ROLES=front_end`,
  `SNS_DATA_ENDPOINTS` and `SNS_DELIVERY_ENDPOINTS`, then restart the
  gateways one at a time with the new list in `SNS_FRONT_END_ENDPOINTS`.
- **Delivery nodes.** Start them with `KYTHIRA_SNS_ROLES=delivery`,
  `SNS_DATA_ENDPOINTS` and the delivery credentials. They take partitions
  that no live lease holds. Stop an old one with SIGTERM: it gives its
  leases back and its partitions move at once. A node that dies instead
  hands them on when its leases lapse, after 30 seconds, and the messages
  of its last uncommitted pass are delivered again. Restart the front ends
  with the new list in `SNS_DELIVERY_ENDPOINTS`. With the capacity loop
  on, it drains a node first instead ([configuration.md](configuration.md#delivery-capacity)).

These settings are read at start, so a change to `SNS_DATA_ENDPOINTS`,
`SNS_FRONT_END_ENDPOINTS` or `SNS_DELIVERY_ENDPOINTS` takes a restart, one
node at a time.

## The data layer: evacuate and release

A data replica moves with an evacuation, which the group's leader carries
out as ordinary Raft membership changes: add the target as a learner, let
it catch up (its publish log segments come with the snapshot), promote it,
hand leadership off if the evacuee leads, and remove the evacuee. Every
data node holds the job, so a move survives a change of leader and goes on
from wherever it stood.

`services/sns/tools/sns_admin.py` makes the calls, signed with
`SNS_FORWARD_SECRET`. Over TLS pass `--cert`/`--key` with a layer identity
that holds `data`, and `--ca`.

```
# 1. Start the new data node. Every node's KYTHIRA_NODE_PEERS and
#    SNS_PEER_ENDPOINTS name it (restart the others one at a time if they
#    do not yet); SNS_DATA_VOTERS, the founders, leaves it out, so it
#    starts with no replica and waits to be added.
KYTHIRA_SNS_ROLES=data,segments KYTHIRA_NODE_ID=4 \
  KYTHIRA_NODE_PEERS=1=d1:7400,2=d2:7400,3=d3:7400,4=d4:7400 \
  SNS_PEER_ENDPOINTS=1=https://d1:9911,2=https://d2:9911,3=https://d3:9911,4=https://d4:9911 \
  SNS_DATA_VOTERS=1,2,3 ... sns_node

# 2. Move node 1's replica to it. List every data node, the new one too:
#    leadership may move to it. Waits until the leader reports the move
#    done; run it again to carry an unfinished move on.
sns_admin.py evacuate https://d1:9911 https://d2:9911 https://d3:9911 https://d4:9911 \
  --from 1 --to 4

# 3. Release node 1's replica, then stop node 1 (or restart it without
#    the data role).
sns_admin.py release https://d1:9911
```

How the steps behave:

- **Status and cancel.** `sns_admin.py status URL` prints a node's view;
  the leader's (`"leader": true`) is the one that counts, with the step it
  is on and `"done": true` at the end. `sns_admin.py cancel URL` drops the
  job on every data node; the group stays as the last step left it, which
  is always a valid configuration.
- **Several topic groups.** Each group's leader moves its own replica of
  the evacuee, so every group the node holds moves at once. With the
  groups placed apart (`SNS_GROUP_REPLICAS`), a group takes the first
  target that does not hold it yet, and `--replicas` is the group's
  replica count, not the data nodes' (pass `--replicas 2` for groups of
  two). No one node sees every group then: each reports
  `"groups_apart": true`, the groups it holds and whether the evacuee is
  gone from them, and `sns_admin.py evacuate` waits until every data node
  listed says so and every group is held by a node other than the
  evacuee. A node that holds no replica of a group serves its topics
  through the nodes that do, so clients see nothing of the move. A
  replica the move adds goes on reaching the group through the others
  until it has applied everything the node already committed there, so
  its delivery worker never reads a cursor back and sends a message
  twice; one the move takes away reads on at the others from where it
  stood.
- **Reversing.** Evacuate the other way (`--from 4 --to 1`). A node that
  was released and runs the data role again joins as a learner, even if
  `SNS_DATA_VOTERS` names it, rather than forming a group from its stale
  membership.
- **Releasing.** Release only an evacuated node, after the move is done:
  it marks the replica released (`data-left` in the data directory) and
  the node discards it at its next start. A node that still holds a
  replica refuses to start without the data role, since the group would
  still count it.
- **Front ends and delivery nodes apart** find the leader among
  `SNS_DATA_ENDPOINTS`; restart them with the new data nodes listed
  before the old ones go.

## Publish logs: in place

A data node's publish log can move without replacing the replica, onto a
segment node's volume or back to the node's own disk:

```
sns_admin.py store https://d1:9911 --to volume [--segment-node s1]
sns_admin.py store https://d1:9911 --to local
```

The segment node must be in the data node's `SNS_SEGMENT_NODES`; left out,
placement chooses. Sealed segments and the written part of active ones are
copied while publishing goes on, then store calls pause while the last
records are copied (the pause, in microseconds, is in the status) and the
node switches over. A refused move leaves the old store serving. The node
records where its log is, so a restart reopens it there, and a volume's
writer epoch rises with each move so an old writer is fenced out.

## Co-located to split

Starting from three nodes with every role:

1. Start three segment nodes (`KYTHIRA_SNS_ROLES=segments`) if the data
   nodes should keep their logs on them, and three data nodes
   (`KYTHIRA_SNS_ROLES=data`, or `data,segments`), listed in every node's
   peers and left out of `SNS_DATA_VOTERS`.
2. Start the front ends, delivery nodes and gateways as above, with
   `SNS_DATA_ENDPOINTS` naming the old nodes and the new data nodes. Move
   clients to the gateways.
3. Evacuate each old node onto a data node, one at a time, waiting for
   each to finish. The old nodes keep serving clients that still reach
   them.
4. Release each old node and stop it, or restart it in a stateless role.
   Restart the front ends and delivery nodes with only the data nodes in
   `SNS_DATA_ENDPOINTS`.

**Split back to co-located** is the same in reverse:

1. Start nodes with every role, listed in every node's peers and left out
   of `SNS_DATA_VOTERS` (a node that once held a replica and was released
   joins as a learner anyway).
2. Evacuate each data node onto one of them, then release it.
3. Move clients back to the co-located nodes, and stop the gateways, front
   ends, delivery nodes, data nodes and segment nodes.

**Stopping midway.** Any point is a working cluster: a mix of co-located
and split nodes serves, and the move can stop there for as long as
needed, or reverse by evacuating the other way.

## What clients see

- Publishes and API calls go on through every step. A call that meets a
  stopping node or a change of leader answers a retryable error
  (`InternalError`, or a connection error) and the SDK retries it.
- Subscribers may see a few duplicates (the same `MessageId`) around a
  delivery node's death or a change of leader, as SNS's at-least-once
  delivery allows ([delivery.md](delivery.md#at-least-once)).
- A delivery can start up to `SNS_DELIVERY_IDLE_MS` later than usual while
  partitions move.
