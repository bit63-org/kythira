#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""s3_gateway_node end to end (.kiro/specs/s3-compatible-storage/ tasks 16,
16a, 17, 17b and 18).

Starts the daemon and talks S3 to it over HTTP with SigV4 signed here
(standard library only, so the test needs no SDK):

  co-located  one node with every role: buckets, objects (HEAD keeps the
              object's Content-Length), listings, and a static website on
              the website listener.
  split       a metadata node (metadata,blobs) behind a front end
              (gateway,front_end) over the internal mutual-TLS listener,
              with certificates carrying layer identities; the same
              requests through the front end, a caller whose identity has
              the wrong role refused on the metadata route, and a front end
              whose metadata node is gone answering 503.
  apart       a gateway alone in front of two front ends over a metadata
              node: calls handed over by prefix, fail-over to the other
              front end, and the internal call route's identity check.
  bodies      (co-located and apart) a body several times the listeners'
              memory bound streamed both ways without the processes' peak
              memory growing by more than a fraction of it; through the
              gateway, a signed aws-chunked body whose second chunk fails
              its signature committing nothing, and a front end lost
              midway through a body committing nothing (task 17b).
  pool        a metadata node without blobs over three blob nodes (blobs
              alone): the node sets the pool in the catalog, chunks land
              on the blob nodes only; the placement admin call moves the
              chunks off one blob node with reads and writes going on, and
              with that node stopped everything still reads (task 19).
  metal       (where the binary has the metal module, which its --help
              says) a metadata node serving metal's host link over four
              blob nodes on metal hosts 11-14: each node reports its host
              on its internal listener, hosts join and go in service with
              racks and power domains from metal, one is cordoned and then
              drained through the link while a writer keeps writing, and
              every acknowledged object reads back; a drain that would
              leave fewer nodes than copies is refused (task 24).
  evacuate    (with Raft) a fourth member joining a running group and the
              third evacuated onto it through the admin call: the index and
              the chunks follow, and the group keeps its majority without
              the evacuee (task 19).
  raft        three co-located members running the index on Raft (where
              the binary was built with RocksDB, which its --help says) and
              a front end naming all three: objects written through one
              member read through the others and the front end; a member
              killed (SIGKILL) while writes go on through the rest; the
              member restarted on its data directory and catching up; and
              every member stopped and started again with nothing lost.

The split, apart, pool and raft layouts need the openssl command to make their
certificates and are skipped (with a message) without it.

usage: s3_gateway_node_test.py <path to s3_gateway_node>
"""

import base64
import datetime
import fcntl
import hashlib
import hmac
import http.client
import json
import os
import random
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

ACCESS_KEY = "AKIDS3NODETEST"
REGION = "us-east-1"
DOMAIN = "s3.kythira.test"
WEBSITE_DOMAIN = "s3-website.kythira.test"


def secret_key() -> str:
    # Built at run time: test material, not a credential.
    return "".join(chr(ord("a") + (i * 7) % 26) for i in range(24))


def _ephemeral_floor() -> int:
    try:
        with open("/proc/sys/net/ipv4/ip_local_port_range") as f:
            low = int(f.read().split()[0])
            if 1024 < low <= 65535:
                return low
    except (OSError, ValueError, IndexError):
        pass
    return 32768


def _open_port_lock():
    path = os.environ.get("KYTHIRA_TEST_PORT_LOCK_FILE") or os.path.join(
        os.environ.get("TMPDIR") or "/tmp", "kythira-test-ports.lock")
    try:
        return os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o666)
    except OSError:
        return -1


_PORT_LOCK = _open_port_lock()
_CLAIMED = set()


def free_port() -> int:
    """A loopback port below the ephemeral range, free now and claimed for
    this process's life, as tests/test_ports.hpp picks them: a port from
    bind(0) is ephemeral, and an outgoing connection (three Raft members
    dialling each other) can be handed it before the daemon binds it. The
    claim is the same one-byte fcntl lock at offset `port` in the same lock
    file, so C++ tests running beside this one never take it either."""
    ceiling = _ephemeral_floor()
    floor = 10000 if ceiling > 12000 else 1025
    for _ in range(500):
        port = random.randint(floor, ceiling - 1)
        if port in _CLAIMED:
            continue
        if _PORT_LOCK >= 0:
            try:
                fcntl.lockf(_PORT_LOCK, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, port, os.SEEK_SET)
            except OSError:
                continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                if _PORT_LOCK >= 0:
                    fcntl.lockf(_PORT_LOCK, fcntl.LOCK_UN, 1, port, os.SEEK_SET)
                continue
        _CLAIMED.add(port)
        return port
    raise RuntimeError("free_port: no free loopback port below the ephemeral range")


def sign(method, path, query, headers, body, payload=None):
    """Adds SigV4 headers for s3 to `headers` (a dict) in place: the body's
    hash, or `payload` (UNSIGNED-PAYLOAD, a streaming marker) as the
    x-amz-content-sha256 value. Returns (signing key, signature, amz date,
    scope) for chunk signatures."""
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date = amz_date[:8]
    headers["x-amz-date"] = amz_date
    headers["x-amz-content-sha256"] = payload or hashlib.sha256(body).hexdigest()
    names = sorted(k.lower() for k in headers)
    canonical_headers = "".join(
        f"{n}:{str(next(v for k, v in headers.items() if k.lower() == n)).strip()}\n"
        for n in names
    )
    signed = ";".join(names)
    pairs = sorted(urllib.parse.parse_qsl(query, keep_blank_values=True))
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in pairs
    )
    canonical = "\n".join(
        [method, path, canonical_query, canonical_headers, signed,
         headers["x-amz-content-sha256"]]
    )
    scope = f"{date}/{REGION}/s3/aws4_request"
    to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope,
         hashlib.sha256(canonical.encode()).hexdigest()]
    )
    key = ("AWS4" + secret_key()).encode()
    for part in (date, REGION, "s3", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/{scope}, "
        f"SignedHeaders={signed}, Signature={sig}"
    )
    return key, sig, amz_date, scope


def request(port, method, target, body=b"", headers=None, signed=True, host=None):
    headers = dict(headers or {})
    headers["Host"] = host or f"127.0.0.1:{port}"
    path, _, query = target.partition("?")
    if body and query:
        # Configuration documents carry their MD5, as S3 requires of most.
        headers["Content-MD5"] = base64.b64encode(hashlib.md5(body).digest()).decode()
    if signed:
        sign(method, path, query, headers, body)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request(method, target, body=body, headers=headers)
        res = conn.getresponse()
        data = res.read()
        return res.status, {k.lower(): v for k, v in res.getheaders()}, data
    finally:
        conn.close()


def wait_for(port, proc, what):
    deadline = time.time() + 30
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{what} exited with {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"{what} did not listen on {port}")


class Failure(Exception):
    pass


def check(cond, what):
    if not cond:
        raise Failure(what)
    print(f"  ok: {what}")


def start(binary, env, log_path):
    full = {k: v for k, v in os.environ.items() if not k.startswith("KYTHIRA_S3_")}
    full.update(env)
    log = open(log_path, "wb")
    return subprocess.Popen([binary], env=full, stdout=log, stderr=subprocess.STDOUT)


def object_round_trip(port, bucket):
    status, _, _ = request(port, "PUT", f"/{bucket}")
    check(status == 200, f"CreateBucket {bucket}")
    payload = os.urandom(300_000)
    status, h, _ = request(port, "PUT", f"/{bucket}/dir/a%20key.bin", payload)
    check(status == 200 and h.get("etag", "").strip('"') == hashlib.md5(payload).hexdigest(),
          "PutObject answers the body's MD5 as its ETag")
    status, h, data = request(port, "HEAD", f"/{bucket}/dir/a%20key.bin")
    check(status == 200 and h.get("content-length") == str(len(payload)) and data == b"",
          "HeadObject keeps the object's Content-Length")
    status, _, data = request(port, "GET", f"/{bucket}/dir/a%20key.bin")
    check(status == 200 and data == payload, "GetObject returns the bytes")
    status, _, data = request(port, "GET", f"/{bucket}/dir/a%20key.bin",
                              headers={"Range": "bytes=10-19"})
    check(status == 206 and data == payload[10:20], "a ranged GetObject returns the range")
    status, _, data = request(port, "GET", f"/{bucket}?list-type=2&prefix=dir%2F")
    check(status == 200 and b"<Key>dir/a key.bin</Key>" in data, "ListObjectsV2 lists the key")
    status, _, data = request(port, "GET", f"/{bucket}/missing")
    check(status == 404 and b"<Code>NoSuchKey</Code>" in data, "a missing key is NoSuchKey")
    status, _, data = request(port, "GET", f"/{bucket}/dir/a%20key.bin", signed=False)
    check(status == 403, "an anonymous read of a private object is refused")


def website(port, website_port, bucket):
    status, _, _ = request(port, "PUT", f"/{bucket}")
    check(status == 200, f"CreateBucket {bucket}")
    status, _, _ = request(
        port, "PUT", f"/{bucket}?ownershipControls",
        b"<OwnershipControls><Rule><ObjectOwnership>ObjectWriter</ObjectOwnership></Rule>"
        b"</OwnershipControls>")
    check(status == 200, "PutBucketOwnershipControls ObjectWriter")
    status, _, _ = request(port, "DELETE", f"/{bucket}?publicAccessBlock")
    check(status == 204, "DeletePublicAccessBlock")
    page = b"<html>hello from kythira</html>"
    status, _, _ = request(port, "PUT", f"/{bucket}/index.html", page,
                           {"x-amz-acl": "public-read", "Content-Type": "text/html"})
    check(status == 200, "PutObject index.html, public-read")
    config = (b"<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix>"
              b"</IndexDocument></WebsiteConfiguration>")
    status, _, data = request(port, "PUT", f"/{bucket}?website", config)
    check(status == 200, f"PutBucketWebsite ({data[:200]!r})")
    status, h, data = request(website_port, "GET", "/", signed=False,
                              host=f"{bucket}.{WEBSITE_DOMAIN}:{website_port}")
    check(status == 200 and data == page and h.get("content-type") == "text/html",
          "the website endpoint serves the index document")
    status, _, data = request(website_port, "GET", "/nothing-here", signed=False,
                              host=f"{bucket}.{WEBSITE_DOMAIN}:{website_port}")
    check(status in (403, 404) and b"<html>" in data.lower(),
          "a missing page is S3's HTML error page")


MIB = 1024 * 1024
# A body several times what the listeners once held whole (their 64 MiB
# whole-body bound), streamed in pieces made as they are sent.
BIG_BODY = 160 * MIB
# The most a process's peak memory may grow while it carries BIG_BODY: the
# data path's chunks in flight and the pieces in the listeners, a fraction
# of the body.
BIG_BODY_GROWTH = 96 * MIB


def peak_bytes(proc):
    """The process's peak resident memory (VmHWM)."""
    with open(f"/proc/{proc.pid}/status") as f:
        for line in f:
            if line.startswith("VmHWM:"):
                return int(line.split()[1]) * 1024
    raise RuntimeError("no VmHWM in /proc status")


def pattern_piece(i, size=MIB):
    return bytes([(i * 7 + 13) % 251]) * size


def big_put(port, target, total=BIG_BODY):
    """PUTs `total` bytes made a MiB at a time, UNSIGNED-PAYLOAD; returns
    the status and the body's SHA-256."""
    headers = {"Host": f"127.0.0.1:{port}", "Content-Length": str(total)}
    path, _, query = target.partition("?")
    sign("PUT", path, query, headers, b"", payload="UNSIGNED-PAYLOAD")
    digest = hashlib.sha256()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    try:
        conn.putrequest("PUT", target, skip_host=True, skip_accept_encoding=True)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        for i in range(total // MIB):
            piece = pattern_piece(i)
            digest.update(piece)
            conn.send(piece)
        res = conn.getresponse()
        res.read()
        return res.status, digest.hexdigest()
    finally:
        conn.close()


def big_get(port, target):
    """GETs `target` a piece at a time; returns the status, the length and
    the SHA-256 of what came."""
    headers = {"Host": f"127.0.0.1:{port}"}
    path, _, query = target.partition("?")
    sign("GET", path, query, headers, b"")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    try:
        conn.request("GET", target, headers=headers)
        res = conn.getresponse()
        digest = hashlib.sha256()
        n = 0
        while True:
            piece = res.read(MIB)
            if not piece:
                break
            digest.update(piece)
            n += len(piece)
        return res.status, n, digest.hexdigest()
    finally:
        conn.close()


def big_bodies(port, procs, bucket):
    """A BIG_BODY object up and down through `port`, with `procs` (name to
    process) each growing its peak memory by less than BIG_BODY_GROWTH."""
    before = {name: peak_bytes(p) for name, p in procs.items()}
    status, digest = big_put(port, f"/{bucket}/big.bin")
    check(status == 200, f"PutObject of {BIG_BODY // MIB} MiB streams in")
    status, n, got = big_get(port, f"/{bucket}/big.bin")
    check(status == 200 and n == BIG_BODY and got == digest,
          f"GetObject streams the {BIG_BODY // MIB} MiB back")
    for name, p in procs.items():
        grew = peak_bytes(p) - before[name]
        check(grew < BIG_BODY_GROWTH,
              f"{name} held no body whole (peak memory grew {grew // MIB} MiB)")


def chunk_signed_put(port, target, chunks, flip_chunk=None):
    """PUTs `chunks` as a signed aws-chunked body; with `flip_chunk`, that
    chunk's data is changed after it was signed."""
    total = sum(len(c) for c in chunks)
    headers = {"Host": f"127.0.0.1:{port}", "Content-Encoding": "aws-chunked",
               "x-amz-decoded-content-length": str(total)}
    path, _, query = target.partition("?")
    key, prev, amz_date, scope = sign("PUT", path, query, headers, b"",
                                      payload="STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
    wire = b""
    for i, data in enumerate(list(chunks) + [b""]):
        to_sign = "\n".join(["AWS4-HMAC-SHA256-PAYLOAD", amz_date, scope, prev,
                             hashlib.sha256(b"").hexdigest(), hashlib.sha256(data).hexdigest()])
        prev = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
        if i == flip_chunk:
            data = b"X" + data[1:]
        wire += f"{len(data):x};chunk-signature={prev}\r\n".encode() + data + b"\r\n"
    headers["Content-Length"] = str(len(wire))
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        conn.request("PUT", target, body=wire, headers=headers)
        res = conn.getresponse()
        return res.status, res.read()
    finally:
        conn.close()


def keys_file(work):
    path = os.path.join(work, "keys")
    with open(path, "w") as f:
        f.write(f"{ACCESS_KEY} {secret_key()} 111122223333 tester admin\n")
    return path


def colocated(binary, work):
    print("co-located")
    port, website_port = free_port(), free_port()
    env = {
        "KYTHIRA_S3_LISTEN": f"127.0.0.1:{port}",
        "KYTHIRA_S3_INSECURE_PLAINTEXT": "1",
        "KYTHIRA_S3_DOMAINS": DOMAIN,
        "KYTHIRA_S3_WEBSITE_LISTEN": f"127.0.0.1:{website_port}",
        "KYTHIRA_S3_WEBSITE_DOMAINS": WEBSITE_DOMAIN,
        "KYTHIRA_S3_STATIC_KEYS_FILE": keys_file(work),
        "KYTHIRA_S3_DATA_DIR": os.path.join(work, "colocated"),
    }
    proc = start(binary, env, os.path.join(work, "colocated.log"))
    try:
        wait_for(port, proc, "the co-located node")
        wait_for(website_port, proc, "the website listener")
        object_round_trip(port, "colocated")
        website(port, website_port, "site")
        big_bodies(port, {"the node": proc}, "colocated")
    finally:
        proc.terminate()
        code = proc.wait(timeout=30)
    check(code == 0, "the node stops cleanly on SIGTERM")


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def make_certs(work, identities=(("meta", "data,segments"), ("front", "gateway,front_end"),
                                 ("gw", "gateway")), cluster="test", ips=("127.0.0.1",),
               dns=()):
    """A CA and one certificate per layer identity, valid for `ips` and
    the host names `dns`."""
    d = os.path.join(work, "pki-" + cluster)
    os.makedirs(d)
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=test-ca",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
    certs = {}
    for name, roles in identities:
        node_id = name
        uri = f"kythira://s3/{cluster}/{node_id}?roles={roles}"
        with open(os.path.join(d, f"{name}.ext"), "w") as f:
            # A section, since the roles' commas would split an inline list.
            f.write("subjectAltName=@alt\n"
                    "extendedKeyUsage=serverAuth,clientAuth\n"
                    "[alt]\n" + "".join(f"IP.{i}={ip}\n" for i, ip in enumerate(ips, 1))
                    + "".join(f"DNS.{i}={n}\n" for i, n in enumerate(dns, 1))
                    + f"URI.1={uri}\n")
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}", cwd=d)
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-out", f"{name}.pem", "-days", "2",
                "-extfile", f"{name}.ext", cwd=d)
        certs[name] = (os.path.join(d, f"{name}.pem"), os.path.join(d, f"{name}.key"))
    return os.path.join(d, "ca.pem"), certs


def internal_call(port, ca, cert, path):
    ctx = ssl.create_default_context(cafile=ca)
    ctx.load_cert_chain(cert[0], cert[1])
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=30)
    try:
        conn.request("POST", path, body=b"\x01\x00\x00\x00\x00")
        res = conn.getresponse()
        return res.status, res.read()
    finally:
        conn.close()


def admin_call(port, ca, cert, method, call, body=None):
    """A live migration admin call (task 19) with a metadata identity."""
    ctx = ssl.create_default_context(cafile=ca)
    ctx.load_cert_chain(cert[0], cert[1])
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=30)
    try:
        data = json.dumps(body).encode() if body is not None else None
        conn.request(method, "/_kythira/s3/admin/v1/" + call, body=data,
                     headers={"Content-Type": "application/json"})
        res = conn.getresponse()
        text = res.read()
        try:
            return res.status, json.loads(text)
        except ValueError:
            return res.status, text
    finally:
        conn.close()


def split(binary, work):
    print("split: metadata,blobs behind gateway,front_end")
    if shutil.which("openssl") is None:
        print("  skipped: no openssl command to make layer identity certificates")
        return
    ca, certs = make_certs(work)
    keys = keys_file(work)
    internal = free_port()
    meta_env = {
        "KYTHIRA_S3_ROLES": "metadata,blobs",
        "KYTHIRA_S3_NODE_ID": "meta",
        "KYTHIRA_S3_CLUSTER": "test",
        "KYTHIRA_S3_INTERNAL_LISTEN": f"127.0.0.1:{internal}",
        "KYTHIRA_S3_INTERNAL_TLS_CERT": certs["meta"][0],
        "KYTHIRA_S3_INTERNAL_TLS_KEY": certs["meta"][1],
        "KYTHIRA_S3_INTERNAL_TLS_CA": ca,
        "KYTHIRA_S3_DATA_DIR": os.path.join(work, "meta"),
    }
    port = free_port()
    front_env = {
        "KYTHIRA_S3_ROLES": "gateway,front_end",
        "KYTHIRA_S3_NODE_ID": "front",
        "KYTHIRA_S3_CLUSTER": "test",
        "KYTHIRA_S3_LISTEN": f"127.0.0.1:{port}",
        "KYTHIRA_S3_INSECURE_PLAINTEXT": "1",
        "KYTHIRA_S3_STATIC_KEYS_FILE": keys,
        "KYTHIRA_S3_METADATA_ENDPOINTS": f"meta=https://127.0.0.1:{internal}",
        "KYTHIRA_S3_INTERNAL_TLS_CERT": certs["front"][0],
        "KYTHIRA_S3_INTERNAL_TLS_KEY": certs["front"][1],
        "KYTHIRA_S3_INTERNAL_TLS_CA": ca,
        "KYTHIRA_S3_DATA_DIR": os.path.join(work, "front"),
    }
    meta = start(binary, meta_env, os.path.join(work, "meta.log"))
    front = None
    try:
        wait_for(internal, meta, "the metadata node")
        front = start(binary, front_env, os.path.join(work, "front.log"))
        wait_for(port, front, "the front end")
        object_round_trip(port, "split")
        status, _ = internal_call(internal, ca, certs["gw"],
                                  "/_kythira/s3/metadata/v1/list_buckets")
        check(status == 403, "a gateway identity may not call the metadata routes")
        status, _ = internal_call(internal, ca, certs["front"],
                                  "/_kythira/s3/metadata/v1/list_buckets")
        check(status == 200, "a front-end identity may")
        meta.terminate()
        meta.wait(timeout=30)
        status, _, data = request(port, "GET", "/split?list-type=2")
        check(status == 503 and b"<Code>ServiceUnavailable</Code>" in data,
              "with its metadata node gone the front end answers 503 ServiceUnavailable")
    finally:
        for p in (front, meta):
            if p is not None and p.poll() is None:
                p.terminate()
                p.wait(timeout=30)


def gateway_apart(binary, work):
    print("apart: a gateway in front of two front ends over a metadata node")
    if shutil.which("openssl") is None:
        print("  skipped: no openssl command to make layer identity certificates")
        return
    ca, certs = make_certs(work, (("meta", "data,segments"), ("fe1", "front_end"),
                                  ("fe2", "front_end"), ("gw", "gateway")), cluster="apart")
    keys = keys_file(work)
    internal = {name: free_port() for name in ("meta", "fe1", "fe2")}

    def tls(name):
        return {
            "KYTHIRA_S3_NODE_ID": name,
            "KYTHIRA_S3_CLUSTER": "apart",
            "KYTHIRA_S3_INTERNAL_TLS_CERT": certs[name][0],
            "KYTHIRA_S3_INTERNAL_TLS_KEY": certs[name][1],
            "KYTHIRA_S3_INTERNAL_TLS_CA": ca,
            "KYTHIRA_S3_DATA_DIR": os.path.join(work, "apart-" + name),
        }

    meta_env = {**tls("meta"), "KYTHIRA_S3_ROLES": "metadata,blobs",
                "KYTHIRA_S3_INTERNAL_LISTEN": f"127.0.0.1:{internal['meta']}"}

    def front_env(name):
        # A front end routes the request again, so it takes the gateway's
        # domains.
        return {**tls(name), "KYTHIRA_S3_ROLES": "front_end",
                "KYTHIRA_S3_INTERNAL_LISTEN": f"127.0.0.1:{internal[name]}",
                "KYTHIRA_S3_DOMAINS": DOMAIN,
                "KYTHIRA_S3_WEBSITE_DOMAINS": WEBSITE_DOMAIN,
                "KYTHIRA_S3_STATIC_KEYS_FILE": keys,
                "KYTHIRA_S3_METADATA_ENDPOINTS": f"meta=https://127.0.0.1:{internal['meta']}"}

    port, website_port = free_port(), free_port()
    gw_env = {**tls("gw"), "KYTHIRA_S3_ROLES": "gateway",
              "KYTHIRA_S3_LISTEN": f"127.0.0.1:{port}",
              "KYTHIRA_S3_INSECURE_PLAINTEXT": "1",
              "KYTHIRA_S3_DOMAINS": DOMAIN,
              "KYTHIRA_S3_WEBSITE_LISTEN": f"127.0.0.1:{website_port}",
              "KYTHIRA_S3_WEBSITE_DOMAINS": WEBSITE_DOMAIN,
              "KYTHIRA_S3_STATIC_KEYS_FILE": keys,
              "KYTHIRA_S3_FRONT_END_ENDPOINTS":
                  f"fe1=https://127.0.0.1:{internal['fe1']},fe2=https://127.0.0.1:{internal['fe2']}"}
    procs = {}
    try:
        procs["meta"] = start(binary, meta_env, os.path.join(work, "apart-meta.log"))
        wait_for(internal["meta"], procs["meta"], "the metadata node")
        for name in ("fe1", "fe2"):
            procs[name] = start(binary, front_env(name), os.path.join(work, f"apart-{name}.log"))
            wait_for(internal[name], procs[name], f"front end {name}")
        procs["gw"] = start(binary, gw_env, os.path.join(work, "apart-gw.log"))
        wait_for(port, procs["gw"], "the gateway")
        object_round_trip(port, "apart")
        website(port, website_port, "apartsite")
        big_bodies(port, {"the gateway": procs["gw"], "front end fe1": procs["fe1"],
                          "front end fe2": procs["fe2"]}, "apart")
        chunks = [os.urandom(200_000), os.urandom(200_000), os.urandom(5_000)]
        status, data = chunk_signed_put(port, "/apart/chunked", chunks, flip_chunk=1)
        check(status == 403 and b"SignatureDoesNotMatch" in data,
              "a chunk whose signature fails midway is refused at the gateway")
        status, _, data = request(port, "GET", "/apart/chunked")
        check(status == 404 and b"NoSuchKey" in data, "and nothing of its body was committed")
        status, _ = chunk_signed_put(port, "/apart/chunked", chunks)
        check(status == 200, "the same body with good chunk signatures is stored")
        status, _, data = request(port, "GET", "/apart/chunked")
        check(status == 200 and data == b"".join(chunks), "and reads back decoded")

        call = "/_kythira/s3/fe/v1/call"
        status, _ = internal_call(internal["fe1"], ca, certs["meta"], call)
        check(status == 403, "only a gateway identity may hand a front end a call")
        status, _ = internal_call(internal["fe1"], ca, certs["gw"], call)
        check(status == 400, "a gateway's malformed call is refused as malformed")

        keys_by_prefix = [f"p{i}/k" for i in range(12)]
        for key in keys_by_prefix:
            status, _, _ = request(port, "PUT", f"/apart/{key}", key.encode())
            check(status == 200, f"PutObject {key} through the gateway")
        procs["fe1"].terminate()
        procs["fe1"].wait(timeout=30)
        for key in keys_by_prefix:
            status, _, data = request(port, "GET", f"/apart/{key}")
            check(status == 200 and data == key.encode(),
                  f"GetObject {key} with front end fe1 gone moves to fe2")
        lost_mid_body(port, procs, "fe2")
        procs["fe2"] = start(binary, front_env("fe2"), os.path.join(work, "apart-fe2b.log"))
        wait_for(internal["fe2"], procs["fe2"], "front end fe2 again")
        status, _, data = request(port, "GET", "/apart/cut.bin")
        check(status == 404 and b"NoSuchKey" in data,
              "the front end lost mid-body committed none of it")
        procs["fe2"].terminate()
        procs["fe2"].wait(timeout=30)
        status, _, data = request(port, "GET", f"/apart/{keys_by_prefix[0]}")
        check(status == 503 and b"<Code>ServiceUnavailable</Code>" in data,
              "with no front end left the gateway answers 503 ServiceUnavailable")
        forged = {"Authorization": "AWS4-HMAC-SHA256 Credential=AKIDNOBODY/20261128/"
                                   f"{REGION}/s3/aws4_request, SignedHeaders=host, "
                                   "Signature=" + "0" * 64}
        status, _, data = request(port, "GET", f"/apart/{keys_by_prefix[0]}", headers=forged,
                                  signed=False)
        check(status in (400, 403) and b"ServiceUnavailable" not in data,
              "a request whose signature fails is answered by the gateway alone")
    finally:
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=30)


def stored_bytes(path):
    """Bytes in the files under a node's store, which may be live.

    A running node keeps writing while this walks: the chunk store writes
    each chunk under tmp/, links it to its final name and unlinks the
    temporary name, so a file listed a moment ago can be gone when it is
    measured. Such a file is skipped; its bytes are under the final name.
    """
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except FileNotFoundError:
                pass
    return total


def blob_pool(binary, work):
    print("pool: a metadata node over three blob nodes")
    if shutil.which("openssl") is None:
        print("  skipped: no openssl command to make layer identity certificates")
        return
    blobs = ("b1", "b2", "b3")
    ca, certs = make_certs(work, (("meta", "gateway,front_end,data"),
                                  *((b, "segments") for b in blobs)), cluster="pool")
    internal = {b: free_port() for b in blobs}

    def tls(name):
        return {"KYTHIRA_S3_CLUSTER": "pool", "KYTHIRA_S3_NODE_ID": name,
                "KYTHIRA_S3_INTERNAL_TLS_CERT": certs[name][0],
                "KYTHIRA_S3_INTERNAL_TLS_KEY": certs[name][1],
                "KYTHIRA_S3_INTERNAL_TLS_CA": ca,
                "KYTHIRA_S3_DATA_DIR": os.path.join(work, "pool-" + name)}

    port, meta_internal = free_port(), free_port()
    meta_env = {**tls("meta"), "KYTHIRA_S3_ROLES": "gateway,front_end,metadata",
                "KYTHIRA_S3_LISTEN": f"127.0.0.1:{port}",
                "KYTHIRA_S3_INTERNAL_LISTEN": f"127.0.0.1:{meta_internal}",
                "KYTHIRA_S3_SWEEP_GRACE_SECONDS": "30",
                "KYTHIRA_S3_INSECURE_PLAINTEXT": "1",
                "KYTHIRA_S3_STATIC_KEYS_FILE": keys_file(work),
                "KYTHIRA_S3_PLACEMENT": "pool",
                "KYTHIRA_S3_BLOB_POOL": "b1@r1,b2@r2,b3@r3",
                "KYTHIRA_S3_BLOB_ENDPOINTS": ",".join(
                    f"{b}=https://127.0.0.1:{internal[b]}" for b in blobs),
                "KYTHIRA_S3_WORKER_INTERVAL_SECONDS": "1"}
    procs = {}
    try:
        for b in blobs:
            procs[b] = start(binary, {**tls(b), "KYTHIRA_S3_ROLES": "blobs",
                                      "KYTHIRA_S3_PLACEMENT": "pool",
                                      "KYTHIRA_S3_INTERNAL_LISTEN": f"127.0.0.1:{internal[b]}"},
                             os.path.join(work, f"pool-{b}.log"))
        for b in blobs:
            wait_for(internal[b], procs[b], f"blob node {b}")
        procs["meta"] = start(binary, meta_env, os.path.join(work, "pool-meta.log"))
        wait_for(port, procs["meta"], "the metadata node")
        status, _, _ = request(port, "PUT", "/pool")
        check(status == 200, "CreateBucket pool")
        payload = os.urandom(3 * MIB)
        # Until the node's worker sets the pool in the catalog, a chunk's
        # co-located home is the metadata node, which has no store.
        until("PutObject succeeds once the pool is set",
              lambda: request(port, "PUT", "/pool/first", payload)[0] == 200)
        status, _, data = request(port, "GET", "/pool/first")
        check(status == 200 and data == payload, "GetObject returns the bytes from the pool")
        for b in blobs:
            check(stored_bytes(os.path.join(work, "pool-" + b, "blobs")) >= len(payload),
                  f"blob node {b} holds a copy of every chunk (three copies, three nodes)")
        check(not os.path.exists(os.path.join(work, "pool-meta", "blobs")),
              "the metadata node stores no chunks")
        object_round_trip(port, "pool2")

        # The placement switch (task 19): b2 leaves the pool. Reads go on
        # while the chunks move, and once the move is done b2 is not needed.
        status, st = admin_call(meta_internal, ca, certs["meta"], "GET", "placement")
        check(status == 200 and st["rule"] == "pool" and st["epoch"] == 1,
              "GET placement shows the pool the node set")
        # The first layout was itself a move (from the default); the next
        # switch waits for it.
        until("the move to the first layout finishes",
              lambda: not admin_call(meta_internal, ca, certs["meta"], "GET",
                                     "placement")[1]["moving"], budget=120)
        status, st = admin_call(meta_internal, ca, certs["meta"], "POST", "placement",
                                {"rule": "pool", "pool": "b1@r1,b3@r3", "copies": 2,
                                 "write_quorum": 2})
        check(status == 200 and st["epoch"] == 2 and st["moving"],
              "POST placement starts a move to a pool without b2")
        status, _ = admin_call(meta_internal, ca, certs["meta"], "POST", "placement",
                               {"rule": "pool", "pool": "b1@r1,b2@r2,b3@r3"})
        check(status == 409, "a second switch waits for the move to finish")
        during = os.urandom(MIB)
        status, _, _ = request(port, "PUT", "/pool/during", during)
        check(status == 200, "a write during the move goes to the new pool")
        check(request(port, "GET", "/pool/first")[2] == payload, "reads go on during the move")
        until("the move finishes",
              lambda: not admin_call(meta_internal, ca, certs["meta"], "GET",
                                     "placement")[1]["moving"], budget=120)

        procs["b2"].terminate()
        procs["b2"].wait(timeout=30)
        status, _, data = request(port, "GET", "/pool/first")
        check(status == 200 and data == payload, "with b2 down the object is still read")
        second = os.urandom(MIB)
        status, _, _ = request(port, "PUT", "/pool/second", second)
        check(status == 200, "with b2 down a write still reaches its quorum of two")
        status, _, data = request(port, "GET", "/pool/second")
        check(status == 200 and data == second, "and reads back")
        check(request(port, "GET", "/pool/during")[2] == during,
              "the object written during the move reads back without b2")
    finally:
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    p.kill()
    with open(os.path.join(work, "pool-meta.log"), "rb") as f:
        check(b"placement epoch 1 set" in f.read(), "the node logs the pool it set")


def metal_call(port, ca, cert, call, host, state, rack="", power="", force=False):
    """One of metal's host link calls, on metal's wire
    (services/metal/include/kythira/metal/service_link.hpp)."""
    body = {"Call": call, "Service": "s3_storage",
            "Host": {"HostId": host, "Class": "storage", "Role": "s3_storage",
                     "Kind": "linux", "State": state, "Rack": rack, "Spine": "",
                     "PowerDomain": power, "ServiceVms": [], "Mixed": False,
                     "CertificateSerial": "", "Trust": "tpm",
                     "AllowHostedSoftware": False}}
    if call in ("drain", "absence"):
        body["Drain"] = {"Force": force, "DeadlineMs": 0}
    ctx = ssl.create_default_context(cafile=ca)
    ctx.load_cert_chain(cert[0], cert[1])
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=30)
    try:
        conn.request("POST", "/kythira-metal/v1/host", body=json.dumps(body).encode(),
                     headers={"Content-Type": "application/json"})
        res = conn.getresponse()
        text = res.read()
        if res.status != 200:
            raise Failure(f"metal {call} host {host} answered {res.status}: {text!r}")
        return json.loads(text)
    finally:
        conn.close()


def blob_get(port, ca, cert, path):
    ctx = ssl.create_default_context(cafile=ca)
    ctx.load_cert_chain(cert[0], cert[1])
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=30)
    try:
        conn.request("GET", path)
        res = conn.getresponse()
        return res.status, res.read()
    finally:
        conn.close()


def metal_hosts(binary, work):
    print("metal: blob nodes on metal hosts, drained through metal's host link")
    if shutil.which("openssl") is None:
        print("  skipped: no openssl command to make layer identity certificates")
        return
    help_text = subprocess.run([binary, "--help"], capture_output=True, timeout=30).stdout
    if b"serves metal's host link" not in help_text:
        print("  skipped: this build has no metal module")
        return
    hosts = (11, 12, 13, 14)
    blobs = tuple(str(h) for h in hosts)
    ca, certs = make_certs(work, (("meta", "gateway,front_end,data"), ("metal", "gateway"),
                                  *((b, "segments") for b in blobs)), cluster="metal")
    internal = {b: free_port() for b in blobs}

    def tls(name):
        return {"KYTHIRA_S3_CLUSTER": "metal", "KYTHIRA_S3_NODE_ID": name,
                "KYTHIRA_S3_INTERNAL_TLS_CERT": certs[name][0],
                "KYTHIRA_S3_INTERNAL_TLS_KEY": certs[name][1],
                "KYTHIRA_S3_INTERNAL_TLS_CA": ca,
                "KYTHIRA_S3_DATA_DIR": os.path.join(work, "metal-" + name)}

    port, meta_internal, metal_port = free_port(), free_port(), free_port()
    meta_env = {**tls("meta"), "KYTHIRA_S3_ROLES": "gateway,front_end,metadata",
                "KYTHIRA_S3_LISTEN": f"127.0.0.1:{port}",
                "KYTHIRA_S3_INTERNAL_LISTEN": f"127.0.0.1:{meta_internal}",
                "KYTHIRA_S3_METAL_LISTEN": f"127.0.0.1:{metal_port}",
                "KYTHIRA_S3_METAL_TLS_CA": ca,
                "KYTHIRA_S3_SWEEP_GRACE_SECONDS": "30",
                "KYTHIRA_S3_INSECURE_PLAINTEXT": "1",
                "KYTHIRA_S3_STATIC_KEYS_FILE": keys_file(work),
                "KYTHIRA_S3_PLACEMENT": "pool",
                # The operator's first pool, before metal has said anything.
                "KYTHIRA_S3_BLOB_POOL": "11@x,12@x,13@x",
                "KYTHIRA_S3_BLOB_ENDPOINTS": ",".join(
                    f"{b}=https://127.0.0.1:{internal[b]}" for b in blobs),
                "KYTHIRA_S3_WORKER_INTERVAL_SECONDS": "1"}
    procs = {}
    stop = threading.Event()
    acked = {}
    errors = []

    def writer():
        i = 0
        while not stop.is_set():
            i += 1
            body = os.urandom(256 * 1024)
            try:
                status, _, _ = request(port, "PUT", f"/metal/w{i}", body)
            except OSError as e:
                errors.append(f"w{i}: {e}")
                continue
            if status == 200:
                acked[f"w{i}"] = body
            time.sleep(0.05)

    def placement():
        return admin_call(meta_internal, ca, certs["meta"], "GET", "placement")[1]

    def node(st, host):
        return next((n for n in st["nodes"] if n.get("host_id") == host), None)

    try:
        for h, b in zip(hosts, blobs):
            procs[b] = start(binary, {**tls(b), "KYTHIRA_S3_ROLES": "blobs",
                                      "KYTHIRA_S3_PLACEMENT": "pool",
                                      "KYTHIRA_METAL_HOST_ID": str(h),
                                      "KYTHIRA_S3_INTERNAL_LISTEN": f"127.0.0.1:{internal[b]}"},
                             os.path.join(work, f"metal-{b}.log"))
        for b in blobs:
            wait_for(internal[b], procs[b], f"blob node {b}")
        procs["meta"] = start(binary, meta_env, os.path.join(work, "metal-meta.log"))
        wait_for(port, procs["meta"], "the metadata node")

        status, body = blob_get(internal["12"], ca, certs["meta"], "/_kythira/s3/blob/v1/host")
        check(status == 200 and json.loads(body) == {"node": "12", "host_id": 12},
              "a blob node reports its metal host to a metadata node")
        status, _ = blob_get(internal["12"], ca, certs["13"], "/_kythira/s3/blob/v1/host")
        check(status == 403, "and not to another blob node")

        status, _, _ = request(port, "PUT", "/metal")
        check(status == 200, "CreateBucket metal")
        until("the first pool is set and its move ends",
              lambda: placement()["epoch"] >= 1 and not placement()["moving"], budget=120)

        racks = {11: ("r1", "pd-a"), 12: ("r2", "pd-a"), 13: ("r3", "pd-b"), 14: ("r4", "pd-b")}
        for h in hosts:
            rack, power = racks[h]
            a = metal_call(metal_port, ca, certs["metal"], "join", h, "ready", rack, power)
            check(a["Status"] == "done", f"host {h} joins once its node reported ({a})")
            until(f"host {h} goes in service",
                  lambda h=h, rack=rack, power=power: metal_call(
                      metal_port, ca, certs["metal"], "refresh", h, "in_service", rack,
                      power)["Status"] == "done", budget=120)
        until("every host is in the pool and the move ends",
              lambda: all(node(placement(), h) for h in hosts) and not placement()["moving"],
              budget=120)
        n13 = node(placement(), 13)
        check(n13["group"] == "r3" and n13["domain"] == "pd-b",
              "host 13's node takes its rack and power domain from metal")

        t = threading.Thread(target=writer, daemon=True)
        t.start()
        time.sleep(2)
        a = metal_call(metal_port, ca, certs["metal"], "refresh", 13, "cordoned", "r3", "pd-b")
        check(a["Status"] == "done" and node(placement(), 13).get("cordoned"),
              "a cordon applies at once")
        a = metal_call(metal_port, ca, certs["metal"], "absence", 13, "cordoned", "r3", "pd-b")
        check(a["Status"] == "done", f"host 13 may be away for a reboot ({a})")
        first = metal_call(metal_port, ca, certs["metal"], "drain", 13, "draining", "r3", "pd-b")
        check(first["Status"] == "pending", f"the drain starts the move ({first})")
        until("the drain of host 13 finishes",
              lambda: metal_call(metal_port, ca, certs["metal"], "drain", 13, "draining", "r3",
                                 "pd-b")["Status"] == "done", budget=180)
        time.sleep(2)
        stop.set()
        t.join(timeout=60)
        check(len(acked) > 10, f"the writer kept writing during the drain ({len(acked)} acked)")
        check(node(placement(), 13) is None, "host 13's node is out of the pool")

        # The drained host's node goes away; every acknowledged object reads.
        procs["13"].terminate()
        procs["13"].wait(timeout=30)
        unread = [key for key, body in acked.items()
                  if request(port, "GET", f"/metal/{key}")[::2] != (200, body)]
        check(not unread, f"every acknowledged object reads back ({len(acked)}, "
                          f"unreadable: {unread[:5]})")

        # Three nodes left for three copies: a second drain is refused.
        a = metal_call(metal_port, ca, certs["metal"], "drain", 12, "draining", "r2", "pd-a")
        check(a["Status"] == "refused" and "no target" in a["Detail"],
              f"a drain below the copy count is refused ({a})")
    finally:
        stop.set()
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    p.kill()
    with open(os.path.join(work, "metal-meta.log"), "rb") as f:
        log = f.read()
    check(b"metal drain host 13 -> done" in log, "the node logs metal's calls")


def lost_mid_body(port, procs, name):
    """Starts a PUT through the gateway, kills front end `name` (the only
    one left) partway through its body, and checks the client is answered
    with a retryable error rather than a stored object."""
    total = 64 * MIB
    headers = {"Host": f"127.0.0.1:{port}", "Content-Length": str(total)}
    sign("PUT", "/apart/cut.bin", "", headers, b"", payload="UNSIGNED-PAYLOAD")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        conn.putrequest("PUT", "/apart/cut.bin", skip_host=True, skip_accept_encoding=True)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        sent = 0
        try:
            for i in range(total // MIB):
                if i == 8:
                    procs[name].kill()
                    procs[name].wait(timeout=30)
                conn.send(pattern_piece(i))
                sent += MIB
        except OSError:
            pass  # the gateway answered and closed before the rest went
        res = conn.getresponse()
        data = res.read()
        check(res.status == 500 and b"InternalError" in data,
              f"a front end killed {sent // MIB} MiB into a body: the gateway answers 500")
    finally:
        conn.close()


def until(what, fn, budget=30):
    """Retries `fn` until it returns true (a node answering 503 while its
    group elects a leader), then checks it."""
    deadline = time.time() + budget
    while True:
        try:
            if fn():
                break
        except OSError:
            pass
        if time.time() > deadline:
            break
        time.sleep(0.2)
    check(fn(), what)


def raft_cluster(binary, work):
    print("raft: three members running the index on Raft, and a front end")
    if shutil.which("openssl") is None:
        print("  skipped: no openssl command to make layer identity certificates")
        return
    ids = ("1", "2", "3")
    every = "gateway,front_end,data,segments"
    ca, certs = make_certs(work, tuple((i, every) for i in ids) +
                           (("front", "gateway,front_end"),), cluster="raft")
    keys = keys_file(work)
    api = {i: free_port() for i in ids}
    internal = {i: free_port() for i in ids}
    raft = {i: free_port() for i in ids}
    peers = ",".join(f"{i}=127.0.0.1:{raft[i]}" for i in ids)
    endpoints = ",".join(f"{i}=https://127.0.0.1:{internal[i]}" for i in ids)

    def member_env(i):
        return {
            "KYTHIRA_S3_NODE_ID": i,
            "KYTHIRA_S3_CLUSTER": "raft",
            "KYTHIRA_S3_LISTEN": f"127.0.0.1:{api[i]}",
            "KYTHIRA_S3_INSECURE_PLAINTEXT": "1",
            "KYTHIRA_S3_STATIC_KEYS_FILE": keys,
            "KYTHIRA_S3_INTERNAL_LISTEN": f"127.0.0.1:{internal[i]}",
            "KYTHIRA_S3_INTERNAL_TLS_CERT": certs[i][0],
            "KYTHIRA_S3_INTERNAL_TLS_KEY": certs[i][1],
            "KYTHIRA_S3_INTERNAL_TLS_CA": ca,
            "KYTHIRA_S3_RAFT_PEERS": peers,
            "KYTHIRA_S3_RAFT_LISTEN": f"127.0.0.1:{raft[i]}",
            "KYTHIRA_S3_METADATA_ENDPOINTS": endpoints,
            "KYTHIRA_S3_DATA_DIR": os.path.join(work, f"raft-{i}"),
        }

    front_port = free_port()
    front_env = {
        "KYTHIRA_S3_ROLES": "gateway,front_end",
        "KYTHIRA_S3_NODE_ID": "front",
        "KYTHIRA_S3_CLUSTER": "raft",
        "KYTHIRA_S3_LISTEN": f"127.0.0.1:{front_port}",
        "KYTHIRA_S3_INSECURE_PLAINTEXT": "1",
        "KYTHIRA_S3_STATIC_KEYS_FILE": keys,
        "KYTHIRA_S3_METADATA_ENDPOINTS": endpoints,
        "KYTHIRA_S3_INTERNAL_TLS_CERT": certs["front"][0],
        "KYTHIRA_S3_INTERNAL_TLS_KEY": certs["front"][1],
        "KYTHIRA_S3_INTERNAL_TLS_CA": ca,
        "KYTHIRA_S3_DATA_DIR": os.path.join(work, "raft-front"),
    }
    procs = {}
    runs = {i: 0 for i in ids}

    def launch(i):
        runs[i] += 1
        procs[i] = start(binary, member_env(i), os.path.join(work, f"raft-{i}-{runs[i]}.log"))

    def get(port, key):
        status, _, data = request(port, "GET", f"/replicated/{key}")
        return status, data

    try:
        for i in ids:
            launch(i)
        for i in ids:
            wait_for(api[i], procs[i], f"member {i}")
        procs["front"] = start(binary, front_env, os.path.join(work, "raft-front.log"))
        wait_for(front_port, procs["front"], "the front end")

        until("the members elect a leader and CreateBucket succeeds through member 1",
              lambda: request(api["1"], "PUT", "/replicated")[0] == 200)
        payload = os.urandom(200_000)
        status, _, _ = request(api["2"], "PUT", "/replicated/first.bin", payload)
        check(status == 200, "PutObject through member 2")
        for i in ids:
            check(get(api[i], "first.bin") == (200, payload),
                  f"member {i} reads the object at once")
        check(get(front_port, "first.bin") == (200, payload),
              "the front end reads it through the metadata endpoints")

        procs["1"].kill()
        procs["1"].wait(timeout=30)
        second = os.urandom(150_000)
        until("with member 1 killed, PutObject through member 3 succeeds",
              lambda: request(api["3"], "PUT", "/replicated/second.bin", second)[0] == 200)
        check(get(api["2"], "second.bin") == (200, second), "member 2 reads it")
        until("the front end fails over to a live member",
              lambda: get(front_port, "second.bin") == (200, second))

        launch("1")
        wait_for(api["1"], procs["1"], "member 1 restarted")
        until("member 1, restarted on its data directory, reads what it missed",
              lambda: get(api["1"], "second.bin") == (200, second))
        check(get(api["1"], "first.bin") == (200, payload), "and what it had")

        for i in ids:
            procs[i].terminate()
        for i in ids:
            check(procs[i].wait(timeout=60) == 0, f"member {i} stops cleanly on SIGTERM")
        for i in ids:
            launch(i)
        for i in ids:
            wait_for(api[i], procs[i], f"member {i} started again")
        until("after every member restarted, the index and the bytes are all there",
              lambda: get(api["3"], "first.bin") == (200, payload) and
              get(api["2"], "second.bin") == (200, second))
        status, _, data = request(api["1"], "GET", "/replicated?list-type=2")
        check(status == 200 and data.count(b"<Key>") == 2, "the listing has both objects")
    finally:
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    p.kill()


def raft_evacuation(binary, work):
    print("evacuate: a fourth member joins and the third is evacuated")
    if shutil.which("openssl") is None:
        print("  skipped: no openssl command to make layer identity certificates")
        return
    ids = ("1", "2", "3", "4")
    every = "gateway,front_end,data,segments"
    ca, certs = make_certs(work, tuple((i, every) for i in ids), cluster="evac")
    keys = keys_file(work)
    api = {i: free_port() for i in ids}
    internal = {i: free_port() for i in ids}
    raft = {i: free_port() for i in ids}

    def member_env(i, members):
        return {
            "KYTHIRA_S3_NODE_ID": i,
            "KYTHIRA_S3_CLUSTER": "evac",
            "KYTHIRA_S3_LISTEN": f"127.0.0.1:{api[i]}",
            "KYTHIRA_S3_INSECURE_PLAINTEXT": "1",
            "KYTHIRA_S3_STATIC_KEYS_FILE": keys,
            "KYTHIRA_S3_INTERNAL_LISTEN": f"127.0.0.1:{internal[i]}",
            "KYTHIRA_S3_INTERNAL_TLS_CERT": certs[i][0],
            "KYTHIRA_S3_INTERNAL_TLS_KEY": certs[i][1],
            "KYTHIRA_S3_INTERNAL_TLS_CA": ca,
            "KYTHIRA_S3_RAFT_PEERS": ",".join(f"{m}=127.0.0.1:{raft[m]}" for m in members),
            "KYTHIRA_S3_RAFT_LISTEN": f"127.0.0.1:{raft[i]}",
            "KYTHIRA_S3_METADATA_ENDPOINTS": ",".join(
                f"{m}=https://127.0.0.1:{internal[m]}" for m in members),
            "KYTHIRA_S3_WORKER_INTERVAL_SECONDS": "1",
            "KYTHIRA_S3_DATA_DIR": os.path.join(work, f"evac-{i}"),
        }

    procs = {}

    def get(i, key):
        status, _, data = request(api[i], "GET", f"/moving/{key}")
        return status, data

    def evac(call="evacuate", method="GET", body=None, at="1"):
        return admin_call(internal[at], ca, certs[at], method, call, body)

    try:
        for i in ("1", "2", "3"):
            procs[i] = start(binary, member_env(i, ("1", "2", "3")),
                             os.path.join(work, f"evac-{i}.log"))
        for i in ("1", "2", "3"):
            wait_for(api[i], procs[i], f"member {i}")
        until("the members elect a leader and CreateBucket succeeds",
              lambda: request(api["1"], "PUT", "/moving")[0] == 200)
        objects = {f"o{n}": os.urandom(100_000 + n) for n in range(4)}
        for key, body in objects.items():
            status, _, _ = request(api["2"], "PUT", f"/moving/{key}", body)
            check(status == 200, f"PutObject {key}")

        # Member 4 joins: it knows every member, and waits to be added.
        procs["4"] = start(binary, {**member_env("4", ids), "KYTHIRA_S3_RAFT_JOIN": "1"},
                           os.path.join(work, "evac-4.log"))
        wait_for(api["4"], procs["4"], "member 4")
        status, body = evac(method="POST", body={
            "node": "3", "replicas": 3,
            "targets": [{"id": "4", "raft": f"127.0.0.1:{raft['4']}",
                         "internal": f"https://127.0.0.1:{internal['4']}"}]})
        check(status == 200 and body["started"], "POST evacuate starts the job")
        check(sorted(body["passed_to"]) == ["2", "3", "4"],
              f"the member that took the call passed it on to the others ({body})")
        until("the index group moves off member 3 onto member 4",
              lambda: evac()[1].get("done") and evac()[1]["voters"] and
              sorted(evac()[1]["voters"]) == ["1", "2", "4"], budget=90)
        for key, body in objects.items():
            until(f"member 4 reads {key}", lambda: get("4", key) == (200, body))
        during = os.urandom(120_000)
        status, _, _ = request(api["4"], "PUT", "/moving/after", during)
        check(status == 200, "PutObject through member 4")

        # Member 3 is gone from the group: with it stopped and member 2 too,
        # members 1 and 4 are still a majority of the three voters.
        procs["3"].terminate()
        procs["3"].wait(timeout=30)
        until("the chunks reach member 4's store (placement repair)",
              lambda: stored_bytes(os.path.join(work, "evac-4", "blobs")) >=
              sum(len(b) for b in objects.values()), budget=60)
        procs["2"].terminate()
        procs["2"].wait(timeout=30)
        last = os.urandom(80_000)
        until("with members 2 and 3 stopped, members 1 and 4 still take writes",
              lambda: request(api["1"], "PUT", "/moving/last", last)[0] == 200, budget=60)
        for key, body in list(objects.items()) + [("after", during), ("last", last)]:
            check(get("4", key) == (200, body), f"member 4 reads {key} with 2 and 3 stopped")
    finally:
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    p.kill()


def refused_layouts(binary, work):
    print("layouts refused at start")
    for env, needle in (
        ({"KYTHIRA_S3_ROLES": "gateway"}, b"KYTHIRA_S3_FRONT_END_ENDPOINTS"),
        ({"KYTHIRA_S3_ROLES": "front_end", "KYTHIRA_S3_INSECURE_PLAINTEXT": "1"},
         b"KYTHIRA_S3_METADATA_ENDPOINTS"),
        ({"KYTHIRA_S3_ROLES": "metadata"}, b"KYTHIRA_S3_PLACEMENT=pool"),
        ({"KYTHIRA_S3_ROLES": "blobs"}, b"KYTHIRA_S3_PLACEMENT=pool"),
        ({"KYTHIRA_S3_ROLES": "storage"}, b"unknown S3 role"),
    ):
        full = {k: v for k, v in os.environ.items() if not k.startswith("KYTHIRA_S3_")}
        full.update(env)
        res = subprocess.run([binary], env=full, capture_output=True, timeout=30)
        check(res.returncode == 2 and needle in res.stderr,
              f"KYTHIRA_S3_ROLES={env['KYTHIRA_S3_ROLES']} stops with a reason")


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    binary = os.path.abspath(sys.argv[1])
    work = tempfile.mkdtemp(prefix="s3-node-test-")
    try:
        refused_layouts(binary, work)
        colocated(binary, work)
        split(binary, work)
        gateway_apart(binary, work)
        blob_pool(binary, work)
        metal_hosts(binary, work)
        help_text = subprocess.run([binary, "--help"], capture_output=True, timeout=30).stdout
        if b"runs the index on Raft" in help_text:
            raft_cluster(binary, work)
            raft_evacuation(binary, work)
        else:
            print("raft: skipped (this build has no RocksDB)")
    except (Failure, RuntimeError, OSError, subprocess.SubprocessError) as e:
        print(f"FAILED: {e}")
        for name in sorted(os.listdir(work)):
            if name.endswith(".log"):
                print(f"--- {name}")
                with open(os.path.join(work, name), "rb") as f:
                    sys.stdout.write(f.read().decode(errors="replace")[-4000:])
        return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
