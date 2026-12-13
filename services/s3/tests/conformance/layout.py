#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""A Kythira S3 layout for the conformance suites
(.kiro/specs/s3-compatible-storage/ task 21, Requirement 17.2).

usage: layout.py <s3_gateway_node> <layout> <work dir> <keys file>

Starts the layout's nodes on loopback, prints `endpoint https://127.0.0.1:P`
once the gateway answers (its CA is <work dir>/api-ca.pem), and runs until SIGTERM or SIGINT, then stops every
node. Exits non-zero, with the nodes' logs, if a node dies meanwhile.

The API is served over TLS (a test CA in the work dir, valid for 127.0.0.1), since S3 refuses SSE-C keys over plain HTTP,
and SSE-S3 has a key-encryption passphrase. Needs the openssl command.

Layouts:

  co-located  one node with every role (gateway, front end, metadata,
              blobs), the index in process;
  split       the four-way split: a gateway, a front end apart from it, a
              metadata node apart from both, and three blob nodes holding
              every chunk in a pool (three copies, write quorum two), each
              a process of its own, the internal hops over mutual TLS with
              layer identities.

KYTHIRA_LAYOUT_ENV_FILE names a file of `NAME=value` lines added to every
node's environment (the AWS interop bundle passes the outbound
credentials this way, since nodes do not inherit KYTHIRA_S3_* variables).

The keys file is the daemon's (KYTHIRA_S3_STATIC_KEYS_FILE): one key per
line, `access-key-id secret account name role`; every account the suite
uses is in it.
"""

import os
import signal
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import s3_gateway_node_test as base  # noqa: E402

DOMAIN = "s3.kythira.test"
POOL = "b1@r1,b2@r2,b3@r3"


def api_env(work, port, keys):
    """What every API-serving node needs: TLS, the domain, keys, SSE-S3.

    KYTHIRA_LAYOUT_API_HOST is the address the API listens on (127.0.0.1;
    0.0.0.0 for clients in containers) and KYTHIRA_LAYOUT_API_IPS more
    addresses, comma-separated, the certificate is valid for, besides
    127.0.0.1 and the S3 domain with its virtual-hosted names. The served
    chain ends with the CA, so a client that trusts what the server sends
    (mint does) can verify it."""
    ips = ["127.0.0.1"] + [ip for ip in os.environ.get("KYTHIRA_LAYOUT_API_IPS", "").split(",")
                           if ip]
    ca, certs = base.make_certs(work, (("api", "gateway"),), cluster="api", ips=tuple(ips),
                                dns=(DOMAIN, f"*.{DOMAIN}"))
    with open(ca) as f:
        ca_pem = f.read()
    with open(os.path.join(work, "api-ca.pem"), "w") as out:
        out.write(ca_pem)
    chain = os.path.join(work, "api-chain.pem")
    with open(certs["api"][0]) as f, open(chain, "w") as out:
        out.write(f.read() + ca_pem)
    passphrase = os.path.join(work, "sse-passphrase")
    with open(passphrase, "w") as f:
        f.write("conformance-sse-s3-passphrase\n")
    host = os.environ.get("KYTHIRA_LAYOUT_API_HOST", "127.0.0.1")
    return {
        "KYTHIRA_S3_LISTEN": f"{host}:{port}",
        "KYTHIRA_S3_TLS_CERT": chain,
        "KYTHIRA_S3_TLS_KEY": certs["api"][1],
        "KYTHIRA_S3_DOMAINS": DOMAIN,
        "KYTHIRA_S3_STATIC_KEYS_FILE": keys,
        "KYTHIRA_S3_SSE_PASSPHRASE_FILE": passphrase,
    }


def co_located(work, keys):
    port = base.free_port()
    env = {**api_env(work, port, keys), "KYTHIRA_S3_DATA_DIR": os.path.join(work, "node")}
    return port, [("node", env, port)]


def split(work, keys):
    names = {"gw": "gateway", "fe": "front_end", "meta": "data",
             "b1": "segments", "b2": "segments", "b3": "segments"}
    ca, certs = base.make_certs(work, tuple(names.items()), cluster="conformance")
    internal = {n: base.free_port() for n in names}
    api = base.free_port()

    def url(n):
        return f"{n}=https://127.0.0.1:{internal[n]}"

    blobs = ",".join(url(b) for b in ("b1", "b2", "b3"))

    def common(n, roles):
        return {
            "KYTHIRA_S3_ROLES": roles,
            "KYTHIRA_S3_NODE_ID": n,
            "KYTHIRA_S3_CLUSTER": "conformance",
            "KYTHIRA_S3_INTERNAL_LISTEN": f"127.0.0.1:{internal[n]}",
            "KYTHIRA_S3_INTERNAL_TLS_CERT": certs[n][0],
            "KYTHIRA_S3_INTERNAL_TLS_KEY": certs[n][1],
            "KYTHIRA_S3_INTERNAL_TLS_CA": ca,
            "KYTHIRA_S3_DATA_DIR": os.path.join(work, n),
        }

    nodes = []
    for b in ("b1", "b2", "b3"):
        nodes.append((b, {**common(b, "blobs"), "KYTHIRA_S3_PLACEMENT": "pool"}, internal[b]))
    nodes.append(("meta", {**common("meta", "metadata"), "KYTHIRA_S3_PLACEMENT": "pool",
                           "KYTHIRA_S3_BLOB_POOL": POOL, "KYTHIRA_S3_BLOB_COPIES": "3",
                           "KYTHIRA_S3_BLOB_WRITE_QUORUM": "2",
                           "KYTHIRA_S3_BLOB_ENDPOINTS": blobs}, internal["meta"]))
    api_side = api_env(work, api, keys)
    fe_side = {k: v for k, v in api_side.items()
               if k not in ("KYTHIRA_S3_LISTEN", "KYTHIRA_S3_TLS_CERT", "KYTHIRA_S3_TLS_KEY")}
    nodes.append(("fe", {**common("fe", "front_end"), **fe_side,
                         "KYTHIRA_S3_METADATA_ENDPOINTS": url("meta"),
                         "KYTHIRA_S3_BLOB_ENDPOINTS": blobs}, internal["fe"]))
    nodes.append(("gw", {**common("gw", "gateway"), **api_side,
                         "KYTHIRA_S3_FRONT_END_ENDPOINTS": url("fe")}, api))
    return api, nodes


LAYOUTS = {"co-located": co_located, "split": split}


def extra_env():
    """KYTHIRA_LAYOUT_ENV_FILE's `NAME=value` lines (blank and # lines skipped)."""
    path = os.environ.get("KYTHIRA_LAYOUT_ENV_FILE")
    if not path:
        return {}
    out = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                name, _, value = line.partition("=")
                out[name] = value
    return out


def main():
    if len(sys.argv) != 5 or sys.argv[2] not in LAYOUTS:
        print(__doc__)
        return 2
    binary, layout, work, keys = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    os.makedirs(work, exist_ok=True)
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    api, nodes = LAYOUTS[layout](work, os.path.abspath(keys))
    extra = extra_env()
    nodes = [(name, {**env, **extra}, port) for name, env, port in nodes]
    procs = {}
    status = 0
    try:
        for name, env, port in nodes:
            procs[name] = base.start(binary, env, os.path.join(work, f"{name}.log"))
            base.wait_for(port, procs[name], f"node {name}")
        print(f"endpoint https://127.0.0.1:{api}", flush=True)
        while not stop:
            dead = [n for n, p in procs.items() if p.poll() is not None]
            if dead:
                print(f"layout {layout}: node(s) {dead} exited", flush=True)
                status = 1
                break
            time.sleep(0.5)
    except RuntimeError as e:
        print(f"layout {layout}: {e}", flush=True)
        status = 1
    finally:
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
        for p in procs.values():
            try:
                p.wait(timeout=30)
            except Exception:  # noqa: BLE001 - kill whatever would not stop
                p.kill()
        if status != 0:
            for name in procs:
                with open(os.path.join(work, f"{name}.log"), "rb") as f:
                    print(f"--- {name}.log\n" + f.read().decode(errors="replace")[-4000:])
    return status


if __name__ == "__main__":
    sys.exit(main())
