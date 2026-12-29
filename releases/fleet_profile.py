#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Fleet profiles (.kiro/specs/image-release-pipeline/ Requirement 5,
design "Fleet profiles", task 2).

A fleet is one set of trust anchors, and every image of a release bakes
some of them in, so a release is built for one fleet from its profile.
A profile is a text file of `key value` lines (`#` starts a comment):

  fleet                 NAME          test, lab, ... (lowercase, digits, -)
  signing-key-id        N             the image key the release signs with
  image-keys            ID:HEX;...    helm's and hull's image keys
                                      (AK_HELM_IMAGE_KEYS); must name
                                      signing-key-id
  controller-keys       ID:HEX;...    hull's controller keys
                                      (AK_HULL_CONTROLLER_KEYS)
  khold-controller-keys ID:HEX;...    the khold service VM's
                                      KYTHIRA_KHOLD_CONTROLLER_KEYS
  db-cert               CERT          the Secure Boot db certificate
  storage-ca            CERT          the khold VM's storage CA
  boot-ca               CERT          the CA boot nodes' certificates
                                      chain to (UKIs' and iPXE's --ca)
  boot-url              URL           the cell boot name service VM images
                                      carry, https://boot.<cell>.<zone>/
                                      (design "Boot URL")
  khold-vm-env          KEY=VALUE     a KYTHIRA_KHOLD_VM_* setting of the
                                      khold VM; repeatable
  channels              N=C ...       rollout channel names to numbers
  min-firmware          N
  cardless-hosts        on|off        antikythera's AK_CARDLESS_HOSTS
  host-storage-vm       on|off        antikythera's AK_HOST_STORAGE_VM
  retired-key-ids       N ...         image key IDs never to sign with

CERT is `pem-b64:` and the base64 of one PEM certificate, so a
production profile fits in one environment variable. `@run` (test fleet
only) means the value comes from the run's own keys (make-run-keys),
made fresh for every run so they prove nothing outside it.

The parser refuses unknown and repeated keys, anything resembling a
private key, an image-keys that does not name signing-key-id, a signing
key that is retired, `@run` outside the test fleet, and a production
key ID in the range the test fleet uses (0xFF00 and up), so a test key
can never be mistaken for a real one.

Usage:
  fleet_profile.py check PROFILE
  fleet_profile.py make-run-keys DIR
  fleet_profile.py resolve PROFILE [--run-keys DIR] --out JSON
"""

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

TEST_FLEET = "test"
TEST_KEY_IDS = range(0xFF00, 0x10000)
RUN = "@run"
MAX_PROFILE_BYTES = 64 * 1024
REPEATABLE = {"khold-vm-env"}
KEY_LIST_KEYS = ("image-keys", "controller-keys", "khold-controller-keys")
CERT_KEYS = ("db-cert", "storage-ca", "boot-ca")
REQUIRED = ("fleet", "signing-key-id", "image-keys", "controller-keys", "khold-controller-keys",
            "db-cert", "storage-ca", "boot-ca", "boot-url")
KNOWN = set(REQUIRED) | {"khold-vm-env", "channels", "min-firmware", "cardless-hosts",
                         "host-storage-vm", "retired-key-ids"}
# Test fleet key IDs, fixed so build A and build B agree without talking.
RUN_KEY_IDS = {"image-keys": 0xFF01, "controller-keys": 0xFF02, "khold-controller-keys": 0xFF03}
KHOLD_VM_ENV = re.compile(r"^KYTHIRA_KHOLD_VM_[A-Z_]+=[A-Za-z0-9:._/,-]+$")
FLEET_NAME = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
BOOT_URL = re.compile(r"^https://[A-Za-z0-9._-]+(:[0-9]+)?(/[A-Za-z0-9._/-]*)?$")
CELL_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
KEY_ENTRY = re.compile(r"^([0-9]{1,5}):([0-9a-f]{64})$")


class ProfileError(Exception):
    def __init__(self, line, reason):
        super().__init__(f"line {line}: {reason}" if line else reason)
        self.line = line
        self.reason = reason


def parse_key_list(text, line):
    keys = {}
    for entry in text.split(";"):
        m = KEY_ENTRY.match(entry)
        if not m:
            raise ProfileError(line, f"key list entry {entry!r}: expected ID:64 lowercase hex")
        key_id = int(m.group(1))
        if not 1 <= key_id <= 0xFFFF:
            raise ProfileError(line, f"key ID {key_id}: 1 to 65535")
        if key_id in keys:
            raise ProfileError(line, f"key ID {key_id} twice")
        keys[key_id] = m.group(2)
    return keys


def parse_cert(text, line):
    if not text.startswith("pem-b64:"):
        raise ProfileError(line, "a certificate is pem-b64:BASE64")
    try:
        pem = base64.b64decode(text[len("pem-b64:"):], validate=True).decode("ascii")
    except (ValueError, UnicodeDecodeError) as e:
        raise ProfileError(line, "a certificate is pem-b64:BASE64") from e
    if "PRIVATE KEY" in pem:
        raise ProfileError(line, "a private key in a profile")
    body = pem.strip()
    if (body.count("-----BEGIN CERTIFICATE-----") != 1 or
            not body.startswith("-----BEGIN CERTIFICATE-----") or
            not body.endswith("-----END CERTIFICATE-----")):
        raise ProfileError(line, "a certificate value is exactly one PEM certificate")
    return body + "\n"


def parse(text):
    """The profile as a dict of raw values (lists for repeatable keys)."""
    if len(text.encode()) > MAX_PROFILE_BYTES:
        raise ProfileError(0, f"a profile is at most {MAX_PROFILE_BYTES} bytes")
    if "PRIVATE KEY" in text:
        raise ProfileError(0, "a private key in a profile")
    raw = {}
    lines = {}
    for n, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        key, _, value = line.partition(" ")
        value = value.strip()
        if key not in KNOWN:
            raise ProfileError(n, f"unknown key {key!r}")
        if key in REPEATABLE:
            if not value:
                raise ProfileError(n, f"{key} needs a value")
            raw.setdefault(key, []).append((n, value))
            continue
        if key in raw:
            raise ProfileError(n, f"{key} given twice")
        raw[key] = value
        lines[key] = n
    for key in REQUIRED:
        if key not in raw:
            raise ProfileError(0, f"{key} is required")
    return check(raw, lines)


def check(raw, lines):
    p = {}
    fleet = raw["fleet"]
    if not FLEET_NAME.match(fleet):
        raise ProfileError(lines.get("fleet"), "fleet: lowercase letters, digits, '-'")
    p["fleet"] = fleet
    test = fleet == TEST_FLEET
    for key, value in raw.items():
        if value == RUN and not test:
            raise ProfileError(lines.get(key), f"{key}: @run only in the test fleet's profile")

    try:
        p["signing-key-id"] = int(raw["signing-key-id"]) if raw["signing-key-id"] != RUN else RUN
    except ValueError as e:
        raise ProfileError(lines.get("signing-key-id"), "signing-key-id: a number") from e
    for key in KEY_LIST_KEYS:
        p[key] = RUN if raw[key] == RUN else parse_key_list(raw[key], lines.get(key))
    for key in CERT_KEYS:
        p[key] = RUN if raw[key] == RUN else parse_cert(raw[key], lines.get(key))

    if not BOOT_URL.match(raw["boot-url"]):
        raise ProfileError(lines.get("boot-url"), "boot-url: https://HOST[:PORT][/PATH]")
    # A service VM image carries this name (design "Boot URL"), so it must
    # be one every boot node of the cell answers for, boot.<cell>.<zone>,
    # never one boot node's address: an IP literal or a node's own name
    # would tie the release to that node.
    host = raw["boot-url"][len("https://"):].split("/", 1)[0].split(":", 1)[0]
    labels = host.split(".")
    if (labels[0] != "boot" or len(labels) < 3 or any(not CELL_LABEL.match(x) for x in labels)
            or all(x.isdigit() for x in labels[1:])):
        raise ProfileError(lines.get("boot-url"),
                           "boot-url: the cell's boot name, https://boot.<cell>.<zone>/")
    p["boot-url"] = raw["boot-url"]

    env = []
    for n, value in raw.get("khold-vm-env", []):
        if not KHOLD_VM_ENV.match(value):
            raise ProfileError(n, "khold-vm-env: KYTHIRA_KHOLD_VM_NAME=VALUE")
        if value.split("=", 1)[0] in (e.split("=", 1)[0] for e in env):
            raise ProfileError(n, f"{value.split('=', 1)[0]} twice")
        env.append(value)
    p["khold-vm-env"] = env

    channels = {}
    for item in raw.get("channels", "").split():
        name, sep, num = item.partition("=")
        if not sep or not re.match(r"^[a-z]+$", name) or not num.isdigit() or \
                not 1 <= int(num) <= 255 or name in channels:
            raise ProfileError(lines.get("channels"), "channels: NAME=1..255 ...")
        channels[name] = int(num)
    p["channels"] = channels
    mf = raw.get("min-firmware", "0")
    if not mf.isdigit() or int(mf) > 0xFFFFFFFF:
        raise ProfileError(lines.get("min-firmware"), "min-firmware: 0 to 2^32-1")
    p["min-firmware"] = int(mf)
    for key in ("cardless-hosts", "host-storage-vm"):
        v = raw.get(key, "off")
        if v not in ("on", "off"):
            raise ProfileError(lines.get(key), f"{key}: on or off")
        p[key] = v == "on"
    retired = set()
    for item in raw.get("retired-key-ids", "").split():
        if not item.isdigit() or not 1 <= int(item) <= 0xFFFF:
            raise ProfileError(lines.get("retired-key-ids"), "retired-key-ids: IDs 1 to 65535")
        retired.add(int(item))
    p["retired-key-ids"] = sorted(retired)

    if p["signing-key-id"] != RUN:
        sid = p["signing-key-id"]
        if not 1 <= sid <= 0xFFFF:
            raise ProfileError(lines.get("signing-key-id"), "signing-key-id: 1 to 65535")
        if p["image-keys"] != RUN and sid not in p["image-keys"]:
            raise ProfileError(lines.get("image-keys"),
                               f"image-keys does not name signing-key-id {sid}")
        if sid in retired:
            raise ProfileError(lines.get("signing-key-id"), f"signing key {sid} is retired")
    if not test:
        ids = [p["signing-key-id"]] + [i for k in KEY_LIST_KEYS for i in p[k]]
        for key_id in ids:
            if key_id in TEST_KEY_IDS:
                raise ProfileError(0, f"key ID {key_id}: 0xFF00 and up are the test fleet's")
    return p


def openssl(*args, stdin=None):
    p = subprocess.run(["openssl", *map(str, args)], input=stdin, capture_output=True,
                       check=False)
    if p.returncode != 0:
        raise ProfileError(0, f"openssl {args[0]}: {p.stderr.decode(errors='replace').strip()}")
    return p.stdout


def ed25519_public_hex(pem_path):
    der = openssl("pkey", "-in", pem_path, "-pubout", "-outform", "DER")
    return der[-32:].hex()


def make_run_keys(out):
    """The test fleet's keys for one run: Ed25519 image, controller and
    khold controller keys, the RSA db key and its certificate, and two
    CAs. Private halves stay in OUT for the sign job; resolve() reads
    only the public halves."""
    import make_db_cert
    os.makedirs(out, mode=0o700, exist_ok=True)
    for name in ("image", "controller", "khold-controller"):
        openssl("genpkey", "-algorithm", "ed25519", "-out", os.path.join(out, f"{name}.key"))
    db_key = os.path.join(out, "db.key")
    openssl("genpkey", "-algorithm", "rsa", "-pkeyopt", "rsa_keygen_bits:2048", "-out", db_key)
    pem = make_db_cert.make_cert(f"file:{db_key}", "kythira test fleet db (one run)", 0)
    with open(os.path.join(out, "db.pem"), "wb") as f:
        f.write(pem)
    for name in ("storage-ca", "boot-ca"):
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", os.path.join(out, f"{name}.key"), "-out", os.path.join(out, f"{name}.pem"),
                "-days", "30", "-subj", f"/CN=kythira test fleet {name} (one run)")


def resolve(profile, run_keys=None):
    """The profile with every @run filled from RUN_KEYS, as plain JSON
    values (key lists as AK_HELM_IMAGE_KEYS-style text)."""
    p = dict(profile)
    needs_run = any(v == RUN for v in p.values())
    if needs_run and not run_keys:
        raise ProfileError(0, "the profile has @run values: --run-keys DIR is required")
    names = {"image-keys": "image", "controller-keys": "controller",
             "khold-controller-keys": "khold-controller"}
    for key in KEY_LIST_KEYS:
        if p[key] == RUN:
            p[key] = {RUN_KEY_IDS[key]: ed25519_public_hex(os.path.join(run_keys, f"{names[key]}.key"))}
    if p["signing-key-id"] == RUN:
        p["signing-key-id"] = RUN_KEY_IDS["image-keys"]
    for key, name in (("db-cert", "db.pem"), ("storage-ca", "storage-ca.pem"),
                      ("boot-ca", "boot-ca.pem")):
        if p[key] == RUN:
            with open(os.path.join(run_keys, name)) as f:
                p[key] = parse_cert("pem-b64:" + base64.b64encode(f.read().encode()).decode(), 0)
    out = {}
    for key, value in p.items():
        if key in KEY_LIST_KEYS:
            value = ";".join(f"{i}:{h}" for i, h in sorted(value.items()))
        out[key] = value
    if out["signing-key-id"] not in [int(e.split(":")[0]) for e in out["image-keys"].split(";")]:
        raise ProfileError(0, "image-keys does not name signing-key-id")
    canonical = json.dumps(out, sort_keys=True, separators=(",", ":")).encode()
    out["digest"] = hashlib.sha256(canonical).hexdigest()
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check")
    c.add_argument("profile")
    m = sub.add_parser("make-run-keys")
    m.add_argument("dir")
    r = sub.add_parser("resolve")
    r.add_argument("profile")
    r.add_argument("--run-keys")
    r.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    try:
        if args.command == "make-run-keys":
            make_run_keys(args.dir)
            return 0
        with open(args.profile, encoding="utf-8") as f:
            profile = parse(f.read())
        if args.command == "check":
            print(f"fleet_profile: {args.profile}: fleet {profile['fleet']}: OK")
            return 0
        resolved = resolve(profile, args.run_keys)
    except (ProfileError, OSError, UnicodeDecodeError) as e:
        print(f"fleet_profile: {e}", file=sys.stderr)
        return 1
    tmp = args.out + ".tmp"
    with open(tmp, "w") as f:
        json.dump(resolved, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
