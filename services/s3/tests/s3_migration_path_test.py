#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""The migration paths of s3_gateway_node, each in both directions, under
load (.kiro/specs/s3-compatible-storage/ task 20, Requirements 16.1-16.4
and 17.4).

Every path starts from three co-located members running the index on Raft
and moves a running cluster while a workload goes on through whichever
nodes serve clients at the time:

  gateway    the gateway role moves to two gateway-only nodes and back.
  front_end  the front-end role moves to two front-end-only nodes and back.
  metadata   the index group moves to three metadata nodes (each joins as a
             learner and one co-located member is evacuated onto it) and
             back, the co-located nodes rejoining on fresh data directories.
  blobs      the chunks move to three blob nodes through the placement admin
             call and back.
  whole      co-located to the four-way split and back with a stop and a
             reversal midway: two steps out, a pause, those two steps back,
             then all four out (gateways, front ends, blob nodes, metadata
             nodes, no co-located node left) and all four back.

Stateless roles move with a drain and a restart (Requirement 16.1): a node
leaves the clients' endpoint list, its calls in flight finish, and it
restarts with its new roles. The metadata role moves through learner,
promote, leadership transfer and remove, driven by the evacuate admin call
(16.2); blob storage moves through placement changes (16.3).

The workload checks Requirement 16.4 throughout:

  * no acknowledged write is lost: every PutObject answered 200 reads back
    byte for byte at the end of every step and of the path, and is in the
    listing;
  * reads stay strongly consistent: each acknowledged PutObject is read back
    at once through another node (read after write), a key overwritten with
    rising versions never reads older than the last acknowledged one, and
    the listing has every acknowledged key (list after write);
  * multipart uploads in progress complete: one is started with its first
    part before every step and completed after it, besides those the
    workload keeps running across steps;
  * presigned URLs issued before a step work after it, for GET and PUT.

A node answering 503 or 500 while a layer moves, or not answering, is
retried through the next node, as a client retries; only an answer that
breaks one of the rules above fails the test.

Needs the index on Raft (an s3_gateway_node built with RocksDB, which its
--help says) and the openssl command; skipped with a message otherwise.

usage: s3_migration_path_test.py <path to s3_gateway_node> [path ...]
       paths: gateway front_end metadata blobs whole (default: all)
"""

import collections
import datetime
import hashlib
import hmac
import http.client
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s3_gateway_node_test as base  # noqa: E402

DOMAIN = base.DOMAIN
MIB = base.MIB
BUCKET = "moving"
# Answers of a layer in motion, which a client retries through another node.
RETRYABLE = {500, 502, 503, 504}
# How long one call keeps retrying before the workload calls the cluster
# unavailable for it.
CALL_BUDGET = 60
POOL = "b1@r1,b2@r2,b3@r3"
EVERY = "gateway,front_end,data,segments"

check = base.check
until = base.until
Failure = base.Failure


def body_of(key, size):
    """The bytes written under `key`: derived from it, so the workload keeps
    sizes only and still checks every byte."""
    seed = hashlib.sha256(key.encode()).digest()
    return (seed * (size // len(seed) + 1))[:size]


def presign(method, path, expires=3600):
    """A presigned URL (SigV4 in the query) for `path`, bound to the Host
    clients use, DOMAIN, as an operator's DNS name stays the same while the
    nodes behind it change."""
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date = amz_date[:8]
    scope = f"{date}/{base.REGION}/s3/aws4_request"
    params = {
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": f"{base.ACCESS_KEY}/{scope}",
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": str(expires),
        "X-Amz-SignedHeaders": "host",
    }
    query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(params.items()))
    canonical = "\n".join([method, path, query, f"host:{DOMAIN}\n", "host", "UNSIGNED-PAYLOAD"])
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + base.secret_key()).encode()
    for part in (date, base.REGION, "s3", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return f"{path}?{query}&X-Amz-Signature={sig}"


class Unavailable(Exception):
    pass


class Workload:
    """PUT, GET, multipart and list load through the nodes that serve
    clients now, checking Requirement 16.4 as it goes."""

    def __init__(self, bucket):
        self.bucket = bucket
        self._lock = threading.Lock()
        self._endpoints = []
        self._inflight = collections.Counter()
        self._calls = {}
        self._next = 0
        self._acked = {}  # key -> size
        self._keys = []  # acknowledged keys, in order
        self._uploads = {}  # completed multipart key -> [(part, size)]
        self._version = 0  # the overwritten key's last acknowledged version
        self.violations = []
        self.ops = collections.Counter()
        self.retries = 0
        self.unavailable = 0
        self._stop = threading.Event()
        self._threads = []

    # The clients' endpoint list (what a load balancer would hold).

    def add(self, port):
        with self._lock:
            if port not in self._endpoints:
                self._endpoints.append(port)

    def drain(self, port, budget=60):
        """Takes `port` out of the list and waits for its calls in flight."""
        with self._lock:
            if port in self._endpoints:
                self._endpoints.remove(port)
        deadline = time.time() + budget
        warned = False
        while time.time() < deadline:
            with self._lock:
                if self._inflight[port] == 0:
                    return
                slow = [c for c in self._calls.values() if c[0] == port and
                        time.time() - c[3] > 5]
            if slow and not warned:
                warned = True
                print(f"  calls through {port} still running after 5 s: {slow}")
            time.sleep(0.05)
        raise Failure(f"calls through port {port} did not finish within {budget} s")

    def _pick(self):
        with self._lock:
            if not self._endpoints:
                return None
            port = self._endpoints[self._next % len(self._endpoints)]
            self._next += 1
            self._inflight[port] += 1
            return port

    def _done(self, port):
        with self._lock:
            self._inflight[port] -= 1

    def call(self, method, target, body=b"", headers=None, signed=True):
        """One S3 call, retried through the next node while the answer is a
        layer in motion."""
        deadline = time.time() + CALL_BUDGET
        last = None
        attempt = 0
        while True:
            port = self._pick()
            if port is not None:
                token = object()
                with self._lock:
                    self._calls[id(token)] = (port, method, target[:60], time.time())
                try:
                    res = base.request(port, method, target, body, headers, signed=signed,
                                       host=DOMAIN)
                except (OSError, http.client.HTTPException) as e:
                    last = repr(e)
                else:
                    if res[0] not in RETRYABLE:
                        return res
                    last = f"{res[0]} {res[2][:200]!r}"
                finally:
                    with self._lock:
                        self._calls.pop(id(token), None)
                    self._done(port)
            else:
                last = "no node serves clients"
            if time.time() > deadline:
                with self._lock:
                    self.unavailable += 1
                raise Unavailable(f"{method} {target.split('?')[0]}: {last}")
            with self._lock:
                self.retries += 1
            attempt += 1
            time.sleep(min(0.05 * attempt, 0.5))

    def violation(self, what):
        with self._lock:
            self.violations.append(what)
        print(f"  VIOLATION: {what}")

    def acked(self, key, size):
        with self._lock:
            if key not in self._acked:
                self._keys.append(key)
            self._acked[key] = size

    def acked_upload(self, upload):
        with self._lock:
            self._uploads[upload["key"]] = [(n, size) for n, _, size in upload["parts"]]

    def counts(self):
        with self._lock:
            return collections.Counter(self.ops)

    def _count(self, kind):
        with self._lock:
            self.ops[kind] += 1

    # Single operations, each checking what it may.

    def put(self, key, size):
        status, _, data = self.call("PUT", f"/{self.bucket}/{key}", body_of(key, size))
        if status != 200:
            self.violation(f"PutObject {key} answered {status}: {data[:200]!r}")
            return False
        self.acked(key, size)
        self._count("put")
        return True

    def get(self, key, size, why):
        status, _, data = self.call("GET", f"/{self.bucket}/{key}")
        if status != 200 or data != body_of(key, size):
            self.violation(f"{why}: GetObject {key} answered {status} with "
                           f"{len(data)} bytes, {size} acknowledged")
            return False
        self._count("get")
        return True

    def listed(self, key):
        status, _, data = self.call(
            "GET", f"/{self.bucket}?list-type=2&prefix={urllib.parse.quote(key, safe='')}")
        if status != 200 or f"<Key>{key}</Key>".encode() not in data:
            self.violation(f"list after write: {key} acknowledged but not listed ({status})")
            return False
        self._count("list")
        return True

    def start_upload(self, key):
        """CreateMultipartUpload and its first (5 MiB) part."""
        status, _, data = self.call("POST", f"/{self.bucket}/{key}?uploads")
        found = re.search(rb"<UploadId>([^<]+)</UploadId>", data)
        if status != 200 or not found:
            self.violation(f"CreateMultipartUpload {key} answered {status}: {data[:200]!r}")
            return None
        upload = {"key": key, "id": found.group(1).decode(), "parts": []}
        if not self.upload_part(upload, 5 * MIB):
            return None
        return upload

    def upload_part(self, upload, size):
        n = len(upload["parts"]) + 1
        uid = urllib.parse.quote(upload["id"], safe="")
        piece = body_of(f"{upload['key']}#{n}", size)
        status, h, data = self.call(
            "PUT", f"/{self.bucket}/{upload['key']}?partNumber={n}&uploadId={uid}", piece)
        if status != 200 or not h.get("etag"):
            self.violation(f"UploadPart {n} of {upload['key']} answered {status}: {data[:200]!r}")
            return False
        upload["parts"].append((n, h["etag"], size))
        return True

    def complete(self, upload):
        """CompleteMultipartUpload. When the node that took the first
        attempt answered 5xx after running it (it was stopping, or the
        answer was lost on the way back), the retry finds the upload
        completed already and gets NoSuchUpload: that is the first
        attempt's success, as an S3 SDK's retry sees it, provided the
        object reads back whole (each upload has a key of its own, so
        nothing else could have written those bytes)."""
        uid = urllib.parse.quote(upload["id"], safe="")
        doc = "<CompleteMultipartUpload>" + "".join(
            f"<Part><PartNumber>{n}</PartNumber><ETag>{etag}</ETag></Part>"
            for n, etag, _ in upload["parts"]) + "</CompleteMultipartUpload>"
        status, _, data = self.call("POST", f"/{self.bucket}/{upload['key']}?uploadId={uid}",
                                    doc.encode())
        again = status == 404 and b"NoSuchUpload" in data
        if not again and (status != 200 or b"<Error>" in data):
            self.violation(f"CompleteMultipartUpload {upload['key']} answered {status}: "
                           f"{data[:300]!r}")
            return False
        status, _, got = self.call("GET", f"/{self.bucket}/{upload['key']}")
        want = b"".join(body_of(f"{upload['key']}#{n}", size) for n, _, size in upload["parts"])
        if status != 200 or got != want:
            self.violation(f"the completed upload {upload['key']} reads {status} with "
                           f"{len(got)} bytes, {len(want)} expected"
                           + (" (its completion answered NoSuchUpload)" if again else ""))
            return False
        self._count("multipart")
        return True

    # The loops.

    def _writer(self):
        n = 0
        while not self._stop.is_set():
            n += 1
            key = f"w/{n:06d}"
            size = 2 * MIB + n if n % 25 == 0 else random.randint(1, 200) * 1000
            try:
                if not self.put(key, size):
                    continue
                # Read after write, through the next node in the list.
                self.get(key, size, "read after write")
                if n % 4 == 0:
                    self.listed(key)
            except Unavailable as e:
                print(f"  (unavailable: {e})")

    def _overwriter(self):
        v = 0
        while not self._stop.is_set():
            v += 1
            body = f"version {v:08d}".encode() * 100
            try:
                status, _, data = self.call("PUT", f"/{self.bucket}/counter", body)
                if status != 200:
                    self.violation(f"PutObject counter v{v} answered {status}: {data[:200]!r}")
                    continue
                with self._lock:
                    self._version = v
                status, _, data = self.call("GET", f"/{self.bucket}/counter")
                got = re.match(rb"version (\d+)", data)
                if status != 200 or not got or int(got.group(1)) < v:
                    self.violation(f"stale read: counter v{v} acknowledged, then read "
                                   f"{status} {data[:20]!r}")
                self._count("overwrite")
            except Unavailable as e:
                print(f"  (unavailable: {e})")
            time.sleep(0.05)

    def _reader(self):
        while not self._stop.is_set():
            with self._lock:
                if not self._keys:
                    key = None
                else:
                    key = random.choice(self._keys)
                    size = self._acked[key]
            if key is None:
                time.sleep(0.1)
                continue
            try:
                self.get(key, size, "an acknowledged object")
            except Unavailable as e:
                print(f"  (unavailable: {e})")

    def _multipart(self):
        n = 0
        while not self._stop.is_set():
            n += 1
            try:
                upload = self.start_upload(f"m/{n:05d}")
                if upload is None:
                    continue
                # The upload stays open for a while, so it spans moves.
                for _ in range(20):
                    if self._stop.is_set():
                        break
                    time.sleep(0.1)
                if not self.upload_part(upload, 300_000 + n):
                    continue
                if self.complete(upload):
                    self.acked_upload(upload)
            except Unavailable as e:
                print(f"  (unavailable: {e})")

    def start(self):
        for fn in (self._writer, self._overwriter, self._reader, self._multipart):
            t = threading.Thread(target=fn, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self):
        self._stop.set()
        for t in self._threads:
            t.join(timeout=CALL_BUDGET + 30)
        self._threads = []

    # Around a step.

    def hold(self, step):
        """Before a step: an upload with its first part, and presigned URLs."""
        with self._lock:
            key = self._keys[-1] if self._keys else None
            size = self._acked.get(key)
        held = {"upload": self.start_upload(f"held/{step}"), "get": None,
                "put": presign("PUT", f"/{self.bucket}/presigned/{step}")}
        if key is not None:
            held["get"] = (presign("GET", f"/{self.bucket}/{key}"), key, size)
        return held

    def release(self, step, held):
        """After the step: the upload completes, the URLs still work."""
        upload = held["upload"]
        check(upload is not None, f"{step}: the upload started before the step")
        check(self.upload_part(upload, 123_457) and self.complete(upload),
              f"{step}: the upload started before the step completes after it")
        self.acked_upload(upload)
        if held["get"] is not None:
            url, key, size = held["get"]
            status, _, data = self.call("GET", url, signed=False)
            check(status == 200 and data == body_of(key, size),
                  f"{step}: a presigned GET issued before the step works after it")
        key = f"presigned/{step}"
        status, _, data = self.call("PUT", held["put"], body_of(key, 77_777), signed=False)
        check(status == 200, f"{step}: a presigned PUT issued before the step works after it "
                             f"({status} {data[:200]!r})")
        self.acked(key, 77_777)
        check(self.get(key, 77_777, "presigned PUT"), f"{step}: and its object reads back")

    def verify(self, what):
        """Every acknowledged object reads back and is listed."""
        with self._lock:
            items = [(k, body_of(k, self._acked[k])) for k in self._keys]
            uploads = dict(self._uploads)
            version = self._version
        items += [(k, b"".join(body_of(f"{k}#{n}", size) for n, size in parts))
                  for k, parts in uploads.items()]
        missing = []
        for key, body in items:
            status, _, data = self.call("GET", f"/{self.bucket}/{key}")
            if status != 200 or data != body:
                missing.append(key)
        check(not missing, f"{what}: all {len(items)} acknowledged objects read back "
                           f"({len(missing)} not: {missing[:5]})")
        listed = set()
        token = None
        while True:
            q = "list-type=2&max-keys=1000"
            if token:
                q += "&continuation-token=" + urllib.parse.quote(token, safe="")
            status, _, data = self.call("GET", f"/{self.bucket}?{q}")
            check(status == 200, f"{what}: ListObjectsV2 answers")
            listed.update(k.decode() for k in re.findall(rb"<Key>([^<]+)</Key>", data))
            found = re.search(rb"<NextContinuationToken>([^<]+)</NextContinuationToken>", data)
            if not found:
                break
            token = found.group(1).decode()
        unlisted = [k for k, _ in items if k not in listed]
        check(not unlisted, f"{what}: and all are listed ({unlisted[:5]})")
        status, _, data = self.call("GET", f"/{self.bucket}/counter")
        got = re.match(rb"version (\d+)", data)
        check(status == 200 and got and int(got.group(1)) >= version,
              f"{what}: the overwritten key reads its last acknowledged version (v{version})")


class Node:
    def __init__(self, name, kind):
        self.name = name
        self.kind = kind  # colocated, meta, front, gateway, blob
        self.proc = None
        self.env = None
        self.runs = 0
        self.gen = 0  # data directory generation: a rejoin starts empty


class Cluster:
    """Nodes whose roles and endpoints follow the layout's state; each step
    changes the state and `reconcile()` restarts what must change."""

    def __init__(self, binary, work, tag, wl):
        self.binary, self.work, self.tag, self.wl = binary, work, tag, wl
        self.nodes = {}
        for name in ("1", "2", "3"):
            self.nodes[name] = Node(name, "colocated")
        for name in ("4", "5", "6"):
            self.nodes[name] = Node(name, "meta")
        for name in ("f1", "f2"):
            self.nodes[name] = Node(name, "front")
        for name in ("g1", "g2"):
            self.nodes[name] = Node(name, "gateway")
        for name in ("b1", "b2", "b3"):
            self.nodes[name] = Node(name, "blob")
        identity = {"colocated": EVERY, "meta": "data,segments", "front": "front_end",
                    "gateway": "gateway", "blob": "segments"}
        self.ca, self.certs = base.make_certs(
            work, tuple((n.name, identity[n.kind]) for n in self.nodes.values()), cluster=tag)
        self.keys = base.keys_file(work)
        self.api = {n: base.free_port() for n in ("1", "2", "3", "g1", "g2")}
        self.internal = {n: base.free_port() for n in self.nodes}
        self.raft = {n: base.free_port() for n in ("1", "2", "3", "4", "5", "6")}
        # The layout.
        self.gw_out = False  # gateways on g1, g2
        self.fe_out = False  # front ends on f1, f2
        self.blob_nodes = False  # b1-b3 running
        self.meta_blobs = True  # metadata nodes hold chunks (co-located placement)
        self.group = ["1", "2", "3"]  # the index group's voters
        self.joining = []  # metadata nodes started to join it
        self.bootstrap = {"1", "2", "3"}  # members that started the group

    # The layout's roles and endpoints.

    def roles(self, name):
        kind = self.nodes[name].kind
        meta = name in self.group or name in self.joining
        if kind == "colocated":
            r = []
            if not self.gw_out:
                r.append("gateway")
            if not self.fe_out:
                r.append("front_end")
            if meta:
                r.append("metadata")
                if self.meta_blobs:
                    r.append("blobs")
            return r
        if kind == "meta":
            return ["metadata"] + (["blobs"] if self.meta_blobs else []) if meta else []
        if kind == "front":
            return ["front_end"] if self.fe_out else []
        if kind == "gateway":
            return ["gateway"] if self.gw_out else []
        return ["blobs"] if self.blob_nodes else []

    def metadata_hosts(self):
        return [n for n in self.group + self.joining]

    def url(self, name):
        return f"https://127.0.0.1:{self.internal[name]}"

    def endpoints(self, names):
        return ",".join(f"{n}={self.url(n)}" for n in names)

    def front_ends(self):
        if self.fe_out:
            return ["f1", "f2"]
        return [n for n in ("1", "2", "3") if "front_end" in self.roles(n)]

    def env(self, name):
        roles = self.roles(name)
        node = self.nodes[name]
        e = {
            "KYTHIRA_S3_ROLES": ",".join(roles),
            "KYTHIRA_S3_NODE_ID": name,
            "KYTHIRA_S3_CLUSTER": self.tag,
            "KYTHIRA_S3_INTERNAL_LISTEN": f"127.0.0.1:{self.internal[name]}",
            "KYTHIRA_S3_INTERNAL_TLS_CERT": self.certs[name][0],
            "KYTHIRA_S3_INTERNAL_TLS_KEY": self.certs[name][1],
            "KYTHIRA_S3_INTERNAL_TLS_CA": self.ca,
            "KYTHIRA_S3_DATA_DIR": os.path.join(self.work, f"{self.tag}-{name}-{node.gen}"),
            "KYTHIRA_S3_WORKER_INTERVAL_SECONDS": "1",
            # A short grace makes the longest write short too, so a move
            # ends within a minute (s3_node.hpp max_write_ms).
            "KYTHIRA_S3_SWEEP_GRACE_SECONDS": "30",
        }
        if self.blob_nodes:
            e["KYTHIRA_S3_BLOB_ENDPOINTS"] = self.endpoints(("b1", "b2", "b3"))
        if "gateway" in roles:
            e.update({"KYTHIRA_S3_LISTEN": f"127.0.0.1:{self.api[name]}",
                      "KYTHIRA_S3_INSECURE_PLAINTEXT": "1"})
            if "front_end" not in roles:
                e["KYTHIRA_S3_FRONT_END_ENDPOINTS"] = self.endpoints(self.front_ends())
        if "gateway" in roles or "front_end" in roles:
            e.update({"KYTHIRA_S3_DOMAINS": DOMAIN, "KYTHIRA_S3_STATIC_KEYS_FILE": self.keys})
        if "front_end" in roles and "metadata" not in roles:
            e["KYTHIRA_S3_METADATA_ENDPOINTS"] = self.endpoints(self.metadata_hosts())
        if "metadata" in roles:
            book = sorted(set(self.group) | {name})
            e.update({
                "KYTHIRA_S3_RAFT_LISTEN": f"127.0.0.1:{self.raft[name]}",
                "KYTHIRA_S3_RAFT_PEERS": ",".join(f"{n}=127.0.0.1:{self.raft[n]}" for n in book),
                "KYTHIRA_S3_METADATA_ENDPOINTS": self.endpoints(book),
            })
            if name not in self.bootstrap:
                e["KYTHIRA_S3_RAFT_JOIN"] = "1"
            if "blobs" not in roles:
                e.update({"KYTHIRA_S3_PLACEMENT": "pool", "KYTHIRA_S3_BLOB_POOL": POOL})
        if roles == ["blobs"]:
            e["KYTHIRA_S3_PLACEMENT"] = "pool"
        return e

    # Processes.

    def running(self, name):
        p = self.nodes[name].proc
        return p is not None and p.poll() is None

    def start(self, name, wait_member=True):
        t0 = time.time()
        node = self.nodes[name]
        env = self.env(name)
        node.runs += 1
        node.env = env
        node.proc = base.start(self.binary, env, os.path.join(
            self.work, f"{self.tag}-{name}-{node.runs}.log"))
        roles = env["KYTHIRA_S3_ROLES"].split(",")
        port = self.api[name] if "gateway" in roles else self.internal[name]
        base.wait_for(port, node.proc, f"{self.tag} node {name}")
        # A node joining the group is not a member until it is evacuated
        # onto, so it cannot read through the group yet.
        if "metadata" in roles and wait_member and "KYTHIRA_S3_RAFT_JOIN" not in env:
            self.wait_member(name)
        if "gateway" in roles:
            self.wl.add(self.api[name])
        print(f"  [{self.tag}] started {name} as {','.join(roles)} ({time.time() - t0:.1f} s)")

    def stop(self, name):
        t0 = time.time()
        node = self.nodes[name]
        if node.env is not None and "gateway" in node.env["KYTHIRA_S3_ROLES"].split(","):
            self.wl.drain(self.api[name])
        if self.running(name):
            node.proc.terminate()
            try:
                node.proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                node.proc.kill()
                node.proc.wait(timeout=30)
        node.env = None
        print(f"  [{self.tag}] stopped {name} ({time.time() - t0:.1f} s)")

    def admin(self, at, method, call, body=None):
        return base.admin_call(self.internal[at], self.ca, self.certs[at], method, call, body)

    def wait_member(self, name):
        """A metadata node is serving once it reads the catalog through the
        group (a leader read)."""
        until(f"{self.tag} node {name} reads the catalog through the index group",
              lambda: self.admin(name, "GET", "placement")[0] == 200, budget=90)

    def any_member(self, avoid=()):
        for n in self.group:
            if n not in avoid and self.running(n):
                return n
        raise Failure(f"no running member of the index group outside {avoid}")

    def reconcile(self):
        """Brings every node to the layout's roles and endpoints, one node at
        a time: first the nodes gaining roles (and new nodes), then those
        whose endpoints changed, then those losing roles, then the nodes left
        with none. That order keeps every endpoint list naming nodes that
        serve the role it is listed for. Metadata nodes restart for their
        address book too: the sweeper lists every chunk store its node knows
        of, and one that is gone would keep it from finding the chunks
        placed, which a move's end and an evacuation's last step wait for."""
        gaining, relisted, losing, stopping = [], [], [], []
        for name, node in self.nodes.items():
            want = self.env(name)
            roles = set(self.roles(name))
            if not self.running(name):
                if roles:
                    gaining.append(name)
                continue
            if not roles:
                stopping.append(name)
                continue
            had = set(node.env["KYTHIRA_S3_ROLES"].split(","))
            if roles > had:
                gaining.append(name)
            elif roles != had:
                losing.append(name)
            elif want != node.env:
                relisted.append(name)
        for name in gaining + relisted + losing:
            if self.running(name):
                self.stop(name)
            self.start(name)
        for name in stopping:
            self.stop(name)

    # Bring-up.

    def bring_up(self):
        for name in self.group:
            self.start(name, wait_member=False)
        for name in self.group:
            self.wait_member(name)
        status, _, data = self.wl.call("PUT", f"/{self.wl.bucket}")
        check(status == 200, f"{self.tag}: CreateBucket {self.wl.bucket} ({status} {data[:200]!r})")

    def shutdown(self):
        for name in self.nodes:
            if self.running(name):
                self.nodes[name].proc.terminate()
        for name in self.nodes:
            p = self.nodes[name].proc
            if p is not None and p.poll() is None:
                try:
                    p.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    p.kill()

    def serving(self):
        return sorted(n for n in self.nodes if self.running(n))

    # The steps, each with its reverse.

    def gateway_out(self):
        self.gw_out = True
        self.reconcile()

    def gateway_in(self):
        self.gw_out = False
        self.reconcile()

    def front_end_out(self):
        self.fe_out = True
        self.reconcile()

    def front_end_in(self):
        self.fe_out = False
        self.reconcile()

    def place(self, doc):
        at = self.any_member()
        status, st = self.admin(at, "POST", "placement", doc)
        check(status == 200 and isinstance(st, dict) and st["moving"],
              f"POST placement {doc['rule']} starts a move ({status} {st})")

        def finished():
            status, st = self.admin(self.any_member(), "GET", "placement")
            return status == 200 and isinstance(st, dict) and not st["moving"]

        # The chunk count grows with the workload, and CI runs the five
        # paths side by side on a few cores: the move back from the pool
        # took over 240 s there (PR #1169).
        until("the move finishes", finished, budget=600)

    def blobs_out(self):
        self.blob_nodes = True
        self.reconcile()
        self.place({"rule": "pool", "pool": POOL, "copies": 3, "write_quorum": 2})
        for b in ("b1", "b2", "b3"):
            check(base.stored_bytes(os.path.join(
                self.work, f"{self.tag}-{b}-{self.nodes[b].gen}", "blobs")) > 0,
                f"blob node {b} holds chunks")
        # The metadata nodes keep no store once the chunks are on the pool.
        self.meta_blobs = False
        self.reconcile()

    def blobs_in(self):
        self.meta_blobs = True
        self.reconcile()
        self.place({"rule": "co_located"})
        self.blob_nodes = False
        self.reconcile()

    def evacuate(self, src, dst):
        """Moves `src`'s replica of the index group to `dst`, which runs
        (joining) already."""
        at = self.any_member(avoid=(src,))
        status, body = self.admin(at, "POST", "evacuate", {
            "node": src, "replicas": len(self.group),
            "targets": [{"id": dst, "raft": f"127.0.0.1:{self.raft[dst]}",
                         "internal": self.url(dst)}]})
        check(status == 200 and body.get("started"), f"POST evacuate {src} onto {dst}")
        want = sorted((set(self.group) - {src}) | {dst})

        def moved():
            status, st = self.admin(at, "GET", "evacuate")
            return (status == 200 and isinstance(st, dict) and st.get("done") and
                    sorted(st["voters"]) == want)

        until(f"the index group moves from {src} onto {dst} (voters {want})", moved, budget=300)
        self.group = [n if n != src else dst for n in self.group]
        self.joining.remove(dst)

    def metadata_out(self):
        self._move_group({"1": "4", "2": "5", "3": "6"})

    def metadata_in(self):
        self._move_group({"4": "1", "5": "2", "6": "3"})

    def _move_group(self, pairs):
        for src, dst in pairs.items():
            node = self.nodes[dst]
            if self.running(dst) or os.path.exists(self.env(dst)["KYTHIRA_S3_DATA_DIR"]):
                # A former member rejoins on an empty data directory.
                node.gen += 1
            self.bootstrap.discard(dst)
            self.joining.append(dst)
            self.reconcile()  # starts (or restarts) dst to join; lists name it
            self.evacuate(src, dst)
            self.reconcile()  # src loses the role; lists drop it


def run_step(cl, wl, step, fn):
    print(f"[{cl.tag}] {step}")
    held = wl.hold(step)
    before = wl.counts()
    started = time.time()
    fn()
    # A step can be over in a couple of seconds (the gateway-out restarts
    # take ~0.3 s each), shorter than one call of a loop that is waiting
    # out the restart it just met. So the check allows the calls started
    # during the step a little time to finish: the load went on if each
    # loop's count moves within STEP_GRACE after the step.
    deadline = time.time() + STEP_GRACE
    after = wl.counts()
    while (time.time() < deadline and
           any(after[k] <= before[k] for k in ("put", "get", "overwrite"))):
        time.sleep(0.2)
        after = wl.counts()
    for kind in ("put", "get", "overwrite"):
        check(after[kind] > before[kind],
              f"{step}: {kind} calls went on during the step ({after[kind] - before[kind]})")
    wl.release(step, held)
    check(not wl.violations, f"{step}: no violation of Requirement 16.4 "
                             f"({len(wl.violations)}: {wl.violations[:3]})")
    print(f"  [{cl.tag}] {step} took {time.time() - started:.0f} s; now running "
          f"{', '.join(cl.serving())}")


# How long after a step its load must show progress (run_step): a
# call that started during the step ends within its budget.
STEP_GRACE = CALL_BUDGET

COLOCATED = ["1", "2", "3"]
FOUR_WAY = ["4", "5", "6", "b1", "b2", "b3", "f1", "f2", "g1", "g2"]


def run_path(binary, work, tag, steps):
    print(f"path: {tag}")
    wl = Workload(BUCKET)
    cl = Cluster(binary, work, tag, wl)
    try:
        cl.bring_up()
        wl.start()
        time.sleep(2)
        for name in steps:
            if name == "pause":
                # The stop midway: the cluster runs half moved for a while
                # before it turns back.
                time.sleep(5)
                wl.verify(f"{tag}: stopped midway")
            elif name == "is_four_way":
                check(cl.serving() == FOUR_WAY,
                      f"{tag}: four-way split, no co-located node left ({cl.serving()})")
                wl.verify(f"{tag}: four-way")
            else:
                run_step(cl, wl, name.replace("_", "-"), getattr(cl, name))
        check(cl.serving() == COLOCATED, f"{tag}: back to three co-located nodes "
                                         f"({cl.serving()})")
        wl.stop()
        wl.verify(f"{tag}: at the end")
        check(not wl.violations, f"{tag}: no violation of Requirement 16.4")
        multipart = wl.counts()["multipart"]
        check(multipart > 0, f"{tag}: multipart uploads completed under load ({multipart})")
        print(f"  [{tag}] {dict(wl.counts())}, {wl.retries} retries, "
              f"{wl.unavailable} calls unanswered within {CALL_BUDGET} s")
    finally:
        wl.stop()
        cl.shutdown()


PATHS = {
    "gateway": ["gateway_out", "gateway_in"],
    "front_end": ["front_end_out", "front_end_in"],
    "metadata": ["metadata_out", "metadata_in"],
    "blobs": ["blobs_out", "blobs_in"],
    # Halfway out, a stop, back; then all the way out and all the way back.
    "whole": ["gateway_out", "front_end_out", "pause", "front_end_in", "gateway_in",
              "gateway_out", "front_end_out", "blobs_out", "metadata_out", "is_four_way",
              "metadata_in", "blobs_in", "front_end_in", "gateway_in"],
}


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    binary = os.path.abspath(sys.argv[1])
    wanted = sys.argv[2:] or list(PATHS)
    unknown = [p for p in wanted if p not in PATHS]
    if unknown:
        print(f"unknown path(s) {unknown}; paths: {' '.join(PATHS)}")
        return 2
    if shutil.which("openssl") is None:
        print("skipped: no openssl command to make layer identity certificates")
        return 0
    help_text = subprocess.run([binary, "--help"], capture_output=True, timeout=30).stdout
    if b"runs the index on Raft" not in help_text:
        print("skipped: this build has no RocksDB, so the index cannot run on Raft")
        return 0
    work = tempfile.mkdtemp(prefix="s3-migration-path-")
    try:
        for tag in wanted:
            run_path(binary, work, tag, PATHS[tag])
    except (Failure, Unavailable, RuntimeError, OSError, subprocess.SubprocessError) as e:
        print(f"FAILED: {e}")
        for name in sorted(os.listdir(work)):
            if name.endswith(".log"):
                print(f"--- {name}")
                with open(os.path.join(work, name), "rb") as f:
                    sys.stdout.write(f.read().decode(errors="replace")[-3000:])
        return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
