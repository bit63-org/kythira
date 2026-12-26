#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""sns_node's membership calls (.kiro/specs/sns-compatible-notifications/
task 10, doc/migration.md).

  sns_admin.py evacuate URL... --from ID --to ID [--to ID] [--replicas N]
      Move node FROM's replicas of the topic groups onto the TO nodes, and
      wait until the leader reports it done: FROM holds no seat, every TO
      votes. List every data node's SNS listener, the TO nodes included:
      leadership may move to one of them on the way. With the groups
      placed apart (SNS_GROUP_REPLICAS), each group takes a TO node that
      does not hold it yet, and the move is done once every data node
      listed reports FROM gone from the groups it holds.
  sns_admin.py status URL
      The node's view of the running move (the leader's is authoritative).
  sns_admin.py cancel URL
      Drop the move on every data node; it stops where it stands.
  sns_admin.py release URL
      Mark the evacuated node at URL's replica released: it discards it at
      its next start. Run it after the evacuation, then stop the node.
  sns_admin.py store URL --to volume [--segment-node ID] | --to local
      Move the publish log of the data node at URL in place, onto a
      segment node's volume or back to its own disk, and wait for it.

Calls are signed with $SNS_FORWARD_SECRET over the path and the body.
Over TLS, --cert/--key present a certificate whose layer identity has the
data role, and --ca checks the node's.
"""

import argparse
import hashlib
import hmac
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

PREFIX = "/_kythira/sns/v1/membership/"


def call(base, name, payload, args, timeout=30.0):
    """(status, parsed answer); status 0 when the node did not answer."""
    path = PREFIX + name
    body = json.dumps(payload)
    req = urllib.request.Request(base.rstrip("/") + path, data=body.encode(), method="POST")
    req.add_header("content-type", "application/json")
    secret = os.environ.get("SNS_FORWARD_SECRET", "")
    if secret:
        t = str(int(time.time()))
        mac = hmac.new(secret.encode(), f"{t}\n{path}\n{body}".encode(), hashlib.sha256)
        req.add_header("x-kythira-forward", f"{t}:{mac.hexdigest()}")
    ctx = None
    if base.startswith("https://"):
        ctx = ssl.create_default_context(cafile=args.ca)
        if args.cert:
            ctx.load_cert_chain(args.cert, args.key)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        text = e.read()
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, {"error": text.decode(errors="replace").strip()}
    except OSError as e:
        return 0, {"error": str(e)}


def evacuate(args):
    payload = {"node": args.from_, "targets": args.to, "replicas": args.replicas}
    deadline = time.monotonic() + args.timeout
    # The first node may be the one leaving, or not lead yet: try each.
    while True:
        for url in args.urls:
            status, out = call(url, "evacuate", payload, args)
            if status == 200:
                break
        else:
            if time.monotonic() > deadline:
                print(f"evacuate refused: {status} {json.dumps(out)}")
                return 1
            time.sleep(2)
            continue
        break
    print(f"set through {url}: {json.dumps(out)}")
    last = None
    while time.monotonic() < deadline:
        leaders = 0
        # Topic groups placed apart (SNS_GROUP_REPLICAS): each node answers
        # for the groups it holds, so the move is done once every data node
        # listed says so.
        views = [call(url, "status", {}, args) for url in args.urls]
        if any(st.get("groups_apart") for status, st in views if status == 200):
            held = set()
            count = 0
            for status, st in views:
                if status == 200 and st.get("node") != args.from_:
                    held.update(st.get("groups_held", []))
                    count = max(count, st.get("topic_groups", 0))
            if (all(status == 200 and st.get("done") for status, st in views)
                    and held >= set(range(count))):
                print(f"moved {args.from_} to {', '.join(args.to)} in every topic group")
                return 0
            if views != last:
                print(json.dumps([st for _, st in views]))
                last = views
            time.sleep(1)
            continue
        for url, (status, st) in zip(args.urls, views):
            if status != 200 or not st.get("leader"):
                continue
            leaders += 1
            if st != last:
                print(f"{url}: {json.dumps(st)}")
                last = st
            voters = st.get("voters", [])
            if st.get("done") and args.from_ not in voters and all(t in voters for t in args.to):
                print(f"moved {args.from_} to {', '.join(args.to)}")
                return 0
        if leaders == 0 and last is not None:
            print("no node given leads the group now; list every data node")
            last = None
        time.sleep(1)
    print(f"the move of {args.from_} did not finish in {args.timeout:.0f} s; "
          "run evacuate again to carry it on, or cancel")
    return 1


def store(args):
    payload = {"to": args.to}
    if args.segment_node:
        payload["segment_node"] = args.segment_node
    if args.max_fence_bytes is not None:
        payload["max_fence_bytes"] = args.max_fence_bytes
    status, out = call(args.url, "store", payload, args)
    if status != 202:
        print(f"store move refused: {status} {json.dumps(out)}")
        return 1
    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        status, st = call(args.url, "store-status", {}, args)
        state = st.get("state") if status == 200 else None
        if state in ("done", "refused"):
            print(f"{state}: {json.dumps(st)}")
            return 0 if state == "done" else 1
        time.sleep(1)
    print(f"the store move did not finish in {args.timeout:.0f} s")
    return 1


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--ca", help="CA bundle that the nodes' certificates chain to")
    p.add_argument("--cert", help="client certificate (layer identity with the data role)")
    p.add_argument("--key", help="its private key")
    sub = p.add_subparsers(dest="command", required=True)
    ev = sub.add_parser("evacuate")
    ev.add_argument("urls", nargs="+", help="data nodes' SNS listeners")
    ev.add_argument("--from", dest="from_", required=True)
    ev.add_argument("--to", action="append", required=True)
    ev.add_argument("--replicas", type=int, default=3, help="voters the group keeps")
    ev.add_argument("--timeout", type=float, default=600.0)
    for name in ("status", "cancel", "release"):
        sub.add_parser(name).add_argument("url")
    st = sub.add_parser("store")
    st.add_argument("url")
    st.add_argument("--to", choices=["volume", "local"], required=True)
    st.add_argument("--segment-node")
    st.add_argument("--max-fence-bytes", type=int)
    st.add_argument("--timeout", type=float, default=600.0)
    args = p.parse_args()

    if args.command == "evacuate":
        return evacuate(args)
    if args.command == "store":
        return store(args)
    status, out = call(args.url, args.command, {}, args)
    print(f"{status} {json.dumps(out)}")
    return 0 if status == 200 else 1


if __name__ == "__main__":
    sys.exit(main())
