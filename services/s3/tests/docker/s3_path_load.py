#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Load and admin tool of the S3 migration-path container scenario
(.kiro/specs/s3-compatible-storage/ task 20, Requirements 16.1-16.4 and
17.4). Runs in the kythira-s3-clients image beside the nodes, which it
reaches by compose service name only.

  s3_path_load.py pki DIR
      A CA, one certificate per node of compose.yml with its layer identity
      (kythira://s3/scenario/<id>?roles=...) and its service name as DNS
      name, an `ops` certificate for the admin calls, and the access keys.
  s3_path_load.py api HOST:PORT...
      Waits until each S3 listener answers (90 s at most).
  s3_path_load.py members HOST...
      Waits until each metadata node reads the catalog through the index
      group (a leader read; 120 s at most).
  s3_path_load.py bucket HOST:PORT
      Creates the scenario's bucket.
  s3_path_load.py run HOST:PORT...
      The workload of s3_migration_path_test.py (PUT, read after write,
      overwrites, reads, list, multipart) through the endpoints named,
      checking Requirement 16.4 as it goes, until a `stop` command. It
      prints `ready` once running and takes commands from `ctl`.
  s3_path_load.py ctl COMMAND [ARG...]
      Run inside the load's container (`exec`): hands COMMAND to the
      running load and prints its answer; exit 0 only when it succeeded.
        endpoints H:P,...   the S3 endpoints clients use from now on; one
                            dropped from the list is drained (its calls in
                            flight finish) before the command returns
        hold STEP           before a step: an upload with its first part
                            and presigned GET and PUT URLs
        release STEP        after it: the upload completes, the URLs work,
                            calls went on during the step, no violation
        verify WHAT         every acknowledged object reads back and is
                            listed
        stop                stops the workload, verifies everything, and
                            answers the summary (JSON)
  s3_path_load.py placement HOST,... RULE
      The placement admin call (task 19) through the first metadata node
      of the list that answers: RULE `pool` (the three blob nodes, three
      copies, write quorum two) or `co_located`; waits for the move to end.
  s3_path_load.py evacuate HOST,... SRC DST
      Moves node SRC's replica of the index group onto node DST (which
      runs, waiting to join), through a member other than SRC, and waits
      until the voters are the old ones with DST for SRC.

Node ids are compose's: `s3-N` is id N (Raft members), `fe-N`, `gw-N` and
`b-N` are fN, gN and bN.
"""

import base64
import hashlib
import http.client
import json
import os
import ssl
import sys
import time
import uuid

# Beside it in the clients image; one directory up in the source tree.
_here = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [_here, os.path.dirname(_here)]
import s3_gateway_node_test as base  # noqa: E402
import s3_migration_path_test as path  # noqa: E402

CLUSTER = "scenario"
PKI = os.environ.get("S3_SCENARIO_PKI", "/pki")
CTL = "/tmp/s3-path-ctl"
INTERNAL_PORT = 9443
RAFT_PORT = 7000
EVERY = "gateway,front_end,data,segments"
POOL = "b1@r1,b2@r2,b3@r3"

# Every node of compose.yml: service name -> (node id, layer identity).
NODES = {
    **{f"s3-{n}": (str(n), EVERY) for n in (1, 2, 3, 7, 8, 9)},
    **{f"s3-{n}": (str(n), "data,segments") for n in (4, 5, 6)},
    **{f"fe-{n}": (f"f{n}", "front_end") for n in (1, 2)},
    **{f"gw-{n}": (f"g{n}", "gateway") for n in (1, 2)},
    **{f"b-{n}": (f"b{n}", "segments") for n in (1, 2, 3)},
    "ops": ("ops", "data,segments"),
}
SERVICE_OF = {node_id: svc for svc, (node_id, _) in NODES.items()}


def log(*args):
    print(*args, flush=True)


# ---- PKI --------------------------------------------------------------------


def pki(d):
    """With the `cryptography` package rather than the openssl command, so
    the clients image needs nothing but pip."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    os.makedirs(d, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    start, end = now - datetime.timedelta(hours=1), now + datetime.timedelta(days=2)

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def write(stem, key, cert):
        with open(os.path.join(d, f"{stem}.key"), "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        with open(os.path.join(d, f"{stem}.pem"), "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (x509.CertificateBuilder()
          .subject_name(name("scenario-ca")).issuer_name(name("scenario-ca"))
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(start).not_valid_after(end)
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                       key_encipherment=False, data_encipherment=False,
                                       key_agreement=False, key_cert_sign=True, crl_sign=True,
                                       encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    write("ca", ca_key, ca)
    for svc, (node_id, roles) in NODES.items():
        key = ec.generate_private_key(ec.SECP256R1())
        uri = f"kythira://s3/{CLUSTER}/{node_id}?roles={roles}"
        cert = (x509.CertificateBuilder()
                .subject_name(name(svc)).issuer_name(ca.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(start).not_valid_after(end)
                .add_extension(x509.SubjectAlternativeName([
                    x509.DNSName(svc), x509.UniformResourceIdentifier(uri)]), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,
                                                      ExtendedKeyUsageOID.CLIENT_AUTH]),
                               critical=False)
                .sign(ca_key, hashes.SHA256()))
        write(svc, key, cert)
    with open(os.path.join(d, "keys"), "w") as f:
        f.write(f"{base.ACCESS_KEY} {base.secret_key()} 111122223333 tester admin\n")
    # Every node reads them as whatever user its image runs as.
    for n in os.listdir(d):
        os.chmod(os.path.join(d, n), 0o644)
    log(f"pki: {len(NODES)} certificates in {d}")


# ---- Calls ------------------------------------------------------------------


def request(endpoint, method, target, body=b"", headers=None, signed=True, host=None):
    """base.request over a "host:port" endpoint instead of a loopback port."""
    headers = dict(headers or {})
    headers["Host"] = host or endpoint
    p, _, query = target.partition("?")
    if body and query:
        headers["Content-MD5"] = base64.b64encode(hashlib.md5(body).digest()).decode()
    if signed:
        base.sign(method, p, query, headers, body)
    h, _, port = endpoint.rpartition(":")
    conn = http.client.HTTPConnection(h, int(port), timeout=30)
    try:
        conn.request(method, target, body=body, headers=headers)
        res = conn.getresponse()
        data = res.read()
        return res.status, {k.lower(): v for k, v in res.getheaders()}, data
    finally:
        conn.close()


# The workload calls base.request(port, ...) at call time; its "port" is an
# endpoint here.
base.request = request


def admin(svc, method, call, body=None):
    """A live migration admin call with the ops (metadata) identity."""
    ctx = ssl.create_default_context(cafile=os.path.join(PKI, "ca.pem"))
    ctx.load_cert_chain(os.path.join(PKI, "ops.pem"), os.path.join(PKI, "ops.key"))
    conn = http.client.HTTPSConnection(svc, INTERNAL_PORT, context=ctx, timeout=30)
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


def answering(svc):
    """Whether `svc` reads the catalog through the index group."""
    try:
        return admin(svc, "GET", "placement")[0] == 200
    except (OSError, http.client.HTTPException):
        return False


def until(what, fn, budget, last=None):
    """Waits for `fn`; on timeout `last()`, if given, says what was seen."""
    deadline = time.time() + budget
    while time.time() < deadline:
        try:
            if fn():
                log(f"ok: {what}")
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.5)
    seen = f"; last seen: {last()}" if last else ""
    raise path.Failure(f"{what}: not within {budget} s{seen}")


def wait_api(endpoints):
    for ep in endpoints:
        def up(ep=ep):
            status, _, _ = request(ep, "GET", "/", host=base.DOMAIN)
            # Anonymous ListBuckets: any answer but a 5xx is a listener up.
            return status < 500
        until(f"{ep} answers the S3 API", up, 90)


def wait_members(services):
    for svc in services:
        until(f"{svc} reads the catalog through the index group", lambda s=svc: answering(s), 120)


def first_answering(services, avoid=()):
    for _ in range(60):
        for svc in services:
            if svc not in avoid and answering(svc):
                return svc
        time.sleep(2)
    raise path.Failure(f"no metadata node of {services} outside {avoid} answers")


def placement(services, rule):
    doc = {"rule": "co_located"}
    if rule == "pool":
        doc = {"rule": "pool", "pool": POOL, "copies": 3, "write_quorum": 2}
    at = first_answering(services)
    status, st = admin(at, "POST", "placement", doc)
    if status != 200 or not isinstance(st, dict) or not st.get("moving"):
        raise path.Failure(f"POST placement {rule} through {at}: {status} {st}")
    log(f"placement {rule} started through {at}")

    seen = []

    def finished():
        status, st = admin(first_answering(services), "GET", "placement")
        seen[:] = [status, st]
        return status == 200 and isinstance(st, dict) and not st["moving"]

    until(f"the move to {rule} placement finishes", finished, 600, last=lambda: seen)


def evacuate(services, src, dst):
    src_id, dst_id = NODES[src][0], NODES[dst][0]
    at = first_answering(services, avoid=(src,))
    _, st = admin(at, "GET", "evacuate")
    before = sorted(st.get("voters", [])) if isinstance(st, dict) else []
    body = {"node": src_id, "replicas": 3,
            "targets": [{"id": dst_id, "raft": f"{dst}:{RAFT_PORT}",
                         "internal": f"https://{dst}:{INTERNAL_PORT}"}]}
    status, answer = admin(at, "POST", "evacuate", body)
    if status != 200 or not isinstance(answer, dict) or not answer.get("started"):
        raise path.Failure(f"POST evacuate {src} onto {dst} through {at}: {status} {answer}")
    log(f"evacuating {src} onto {dst} through {at} (voters were {before}, "
        f"passed to {answer.get('passed_to')})")

    # Each member keeps the job in memory, passed on by the node that took
    # the call, and only the group's leader acts on it. A member the
    # pass-on missed never runs it if leadership moves there: under rootless
    # Podman the target's name may not resolve yet when the call arrives
    # (aardvark-dns learns a new container late), and the resolve stalls
    # the leader long enough to lose leadership to that very target. So
    # every member and the target must hold the job; one that does not
    # gets the call itself, without passing it on.
    for svc in [s for s in services if s != at] + [dst]:
        def holds(svc=svc):
            status, st = admin(svc, "GET", "evacuate")
            if status == 200 and isinstance(st, dict):
                voters = st.get("voters", [])
                # Holds the job, or has seen the move finish already.
                if st.get("job") or (dst_id in voters and src_id not in voters):
                    return True
            admin(svc, "POST", "evacuate", dict(body, fan_out=False))
            return False

        until(f"{svc} holds the evacuation of {src}", holds, 60)

    seen = []

    def moved():
        status, st = admin(at, "GET", "evacuate")
        seen[:] = [status, st]
        if status != 200 or not isinstance(st, dict) or not st.get("done"):
            return False
        voters = st["voters"]
        return dst_id in voters and src_id not in voters and len(voters) == 3

    until(f"the index group moves from {src} onto {dst}", moved, 300, last=lambda: seen)


# ---- The workload -----------------------------------------------------------


def run(endpoints):
    wl = path.Workload(path.BUCKET)
    for ep in endpoints:
        wl.add(ep)
    wl.start()
    os.makedirs(CTL, exist_ok=True)
    held = {}
    log("ready")
    last_report = time.time()
    while True:
        names = sorted(n for n in os.listdir(CTL) if n.endswith(".cmd"))
        for name in names:
            full = os.path.join(CTL, name)
            with open(full) as f:
                cmd = json.load(f)
            os.remove(full)
            ok, out = True, ""
            try:
                out, stop = command(wl, held, cmd["args"])
            except (path.Failure, path.Unavailable) as e:
                ok, out, stop = False, str(e), False
            tmp = os.path.join(CTL, name[:-4] + ".tmp")
            with open(tmp, "w") as f:
                json.dump({"ok": ok, "out": out}, f)
            done = os.path.join(CTL, name[:-4] + ".done")
            os.rename(tmp, done)
            log(f"ctl {' '.join(cmd['args'])}: {'ok' if ok else 'FAILED'} {out[:300]}")
            if stop:
                # The container ends with this process, and an `exec` still
                # waiting for its answer would end with it: wait for the
                # answer to be taken first.
                deadline = time.time() + 60
                while os.path.exists(done) and time.time() < deadline:
                    time.sleep(0.2)
                return 0
        if time.time() - last_report > 30:
            last_report = time.time()
            log(f"load: {dict(wl.counts())}, {wl.retries} retries, "
                f"{len(wl.violations)} violations")
        time.sleep(0.2)


def command(wl, held, args):
    """One ctl command: (answer, whether the load stops)."""
    what, rest = args[0], args[1:]
    if what == "endpoints":
        want = [e for e in rest[0].split(",") if e]
        with wl._lock:
            now = list(wl._endpoints)
        for ep in want:
            wl.add(ep)
        for ep in now:
            if ep not in want:
                wl.drain(ep)
        return f"clients use {', '.join(want)}", False
    if what == "hold":
        step = rest[0]
        held[step] = (wl.hold(step), wl.counts(), time.time())
        return f"holding an upload and presigned URLs across {step}", False
    if what == "release":
        step = rest[0]
        h, before, started = held.pop(step)
        after = wl.counts()
        for kind in ("put", "get", "overwrite"):
            path.check(after[kind] > before[kind],
                       f"{step}: {kind} calls went on during the step "
                       f"({after[kind] - before[kind]})")
        wl.release(step, h)
        path.check(not wl.violations, f"{step}: no violation of Requirement 16.4 "
                                      f"({len(wl.violations)}: {wl.violations[:3]})")
        return f"{step} took {time.time() - started:.0f} s", False
    if what == "verify":
        wl.verify(rest[0])
        return f"verified {rest[0]}", False
    if what == "stop":
        wl.stop()
        problems = list(wl.violations)
        try:
            wl.verify("at the end")
        except (path.Failure, path.Unavailable) as e:
            problems.append(str(e))
        counts = wl.counts()
        if counts["multipart"] == 0:
            problems.append("no multipart upload completed under load")
        summary = {"counts": dict(counts), "retries": wl.retries,
                   "unavailable": wl.unavailable, "problems": problems}
        return json.dumps(summary), True
    raise path.Failure(f"unknown command {what}")


def ctl(args):
    os.makedirs(CTL, exist_ok=True)
    name = f"{time.time_ns()}-{uuid.uuid4().hex[:8]}"
    tmp = os.path.join(CTL, name + ".json")
    with open(tmp, "w") as f:
        json.dump({"args": args}, f)
    os.rename(tmp, os.path.join(CTL, name + ".cmd"))
    done = os.path.join(CTL, name + ".done")
    deadline = time.time() + 900
    while not os.path.exists(done):
        if time.time() > deadline:
            print(f"ctl {' '.join(args)}: no answer within 900 s")
            return 1
        time.sleep(0.2)
    with open(done) as f:
        answer = json.load(f)
    os.remove(done)
    print(answer["out"])
    return 0 if answer["ok"] else 1


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    what, args = sys.argv[1], sys.argv[2:]
    try:
        if what == "pki":
            pki(args[0])
        elif what == "api":
            wait_api(args)
        elif what == "members":
            wait_members(args)
        elif what == "bucket":
            status, _, data = request(args[0], "PUT", f"/{path.BUCKET}", host=base.DOMAIN)
            path.check(status == 200, f"CreateBucket {path.BUCKET} ({status} {data[:200]!r})")
        elif what == "run":
            return run(args)
        elif what == "ctl":
            return ctl(args)
        elif what == "placement":
            placement(args[0].split(","), args[1])
        elif what == "evacuate":
            evacuate(args[0].split(","), args[1], args[2])
        else:
            print(__doc__)
            return 2
    except (path.Failure, path.Unavailable, OSError, http.client.HTTPException) as e:
        print(f"FAILED: {e}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
