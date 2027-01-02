#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""The release pipeline's publish stage (.kiro/specs/image-release-pipeline/
Requirements 7 and 8.1-8.3, task 8).

It takes a signed release directory, as the sign stage leaves it:

    DIR/release.json                  the ledger entry (format 1)
    DIR/images/<digest>/data          the image as booted
    DIR/images/<digest>/manifest      ak-image-pack --host's four objects,
    DIR/images/<digest>/descriptor    descriptor and release signed by
    DIR/images/<digest>/release       ak-image-sign
    DIR/boot/<digest>/<file>          a firmware-loaded binary (metal's
                                      iPXE, snponly.efi), Secure Boot
                                      signed and not packed

and writes it to the fleet's boot store, then registers the images
metal boots by role. It holds no signing key and needs none: it checks
what it can without one (every object present, every digest right, the
release number next in the ledger) and, given ak-image-sign and the
fleet's public image keys, the signatures too.

Order, so that a reader never sees a release whose objects are missing
and a failure part way leaves nothing that names it:

  1. per image: data, manifest, descriptor, release, under
     v1/images/<digest>/; per boot binary, v1/boot/<digest>/<file>;
  2. the ledger entry, v1/releases/<number>, with If-None-Match: * so two
     releases racing for a number cannot both win;
  3. PutImage for each Kythira host image (role khold or s3_storage).

Every write is idempotent: an object already there with the same bytes
is left, one with other bytes fails the release (content addressing
means that cannot happen honestly). A re-run after a failure therefore
picks up where it stopped.

Publishing assigns no host anything. The output is the release number
and each image's HostRelease digest, the controller rollout's input,
and the metal settings for the discovery and wipe images, which metal
takes from its node settings rather than PutImage.

Stores: `s3://BUCKET[/PREFIX]` through the `aws s3api` CLI
(KYTHIRA_AWS_CLI overrides the binary, --endpoint-url reaches a Kythira
S3, --ca-bundle trusts a fleet's own CA for it), or `dir:PATH`, a directory laid out the same way, for the test
fleet and local checks. Metal: its admin API (POST /, X-Amz-Target,
SigV4 for service `metal`), with credentials from METAL_ACCESS_KEY_ID /
METAL_SECRET_ACCESS_KEY (and METAL_SESSION_TOKEN).
"""

import argparse
import datetime
import hashlib
import hmac
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

OBJECTS = ("data", "manifest", "descriptor", "release")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
KINDS = {"hull", "kythira-host", "discovery", "wipe", "card", "helm-guest", "storage-vm",
         "service-vm"}
SERVICES = ("khold", "s3_storage")
# Firmware-loaded binaries and the one file name each is published as.
BOOT_KINDS = {"ipxe": "snponly.efi", "installer": "installer.efi"}
# The boot kinds metal has a setting for (metal_module.hpp); antikythera's
# kvm installer has none yet, so it is published but named in no setting.
METAL_BOOT_SETTINGS = {"ipxe": "KYTHIRA_METAL_IPXE_BINARY"}
METAL_TARGET = "KythiraMetal_20261127."
METAL_CONTENT_TYPE = "application/x-amz-json-1.1"


class PublishError(Exception):
    pass


def is_hex64(v):
    return isinstance(v, str) and HEX64.match(v) is not None


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# ---- the release directory ---------------------------------------------------


def load_release(root):
    """release.json, checked against the objects beside it."""
    root = pathlib.Path(root)
    try:
        entry = json.loads((root / "release.json").read_text())
    except (OSError, ValueError) as e:
        raise PublishError(f"{root}/release.json: {e}") from e
    if entry.get("format") != 1:
        raise PublishError("release.json: format is not 1")
    for key in ("fleet", "number", "kythira", "antikythera", "profile", "images", "approver",
                "run"):
        if key not in entry:
            raise PublishError(f"release.json: no {key}")
    number = entry["number"]
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise PublishError("release.json: number is not a positive integer")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", str(entry["fleet"])):
        raise PublishError("release.json: bad fleet name")
    images = entry["images"]
    if not isinstance(images, list) or not images:
        raise PublishError("release.json: no images")
    seen = set()
    for i, img in enumerate(images):
        where = f"release.json: image {i}"
        if not isinstance(img, dict):
            raise PublishError(f"{where}: not an object")
        kind, digest = img.get("kind"), img.get("digest")
        if kind not in KINDS:
            raise PublishError(f"{where}: unknown kind {kind!r}")
        if not is_hex64(digest):
            raise PublishError(f"{where}: digest is not SHA-256 hex")
        if img.get("service") not in (SERVICES if kind == "service-vm" else (None, "")):
            raise PublishError(f"{where}: service {img.get('service')!r} for kind {kind}")
        if kind == "kythira-host" and img.get("service") not in (None, ""):
            raise PublishError(f"{where}: a kythira-host image names its role, not a service")
        if kind == "kythira-host" and img.get("role") not in SERVICES:
            raise PublishError(f"{where}: kythira-host role is not khold or s3_storage")
        if kind in ("kythira-host", "discovery", "wipe", "hull") and not is_hex64(img.get("pcr11")):
            raise PublishError(f"{where}: {kind} needs pcr11")
        # The same digest may be listed twice (discovery and wipe are one
        # file), but only once per kind.
        if (kind, digest) in seen:
            raise PublishError(f"{where}: {kind} {digest} listed twice")
        seen.add((kind, digest))
        d = root / "images" / digest
        for name in OBJECTS:
            if not (d / name).is_file():
                raise PublishError(f"{where}: images/{digest}/{name} missing")
        if sha256((d / "data").read_bytes()) != digest:
            raise PublishError(f"{where}: images/{digest}/data is not its digest")
        for name in ("descriptor", "release"):
            want = img.get(f"{name}_sha256", "")
            if sha256((d / name).read_bytes()) != want:
                raise PublishError(f"{where}: images/{digest}/{name} is not {name}_sha256")
    boot = entry.get("boot", [])
    if not isinstance(boot, list):
        raise PublishError("release.json: boot is not a list")
    kinds = set()
    for i, b in enumerate(boot):
        where = f"release.json: boot {i}"
        if not isinstance(b, dict) or b.get("kind") not in BOOT_KINDS:
            raise PublishError(f"{where}: unknown kind {b.get('kind') if isinstance(b, dict) else b!r}")
        # One iPXE; one kvm installer per server model, by name.
        key = (b["kind"], b.get("name")) if b["kind"] == "installer" else b["kind"]
        if key in kinds:
            raise PublishError(f"{where}: {b['kind']} listed twice")
        kinds.add(key)
        if b.get("file") != BOOT_KINDS[b["kind"]]:
            raise PublishError(f"{where}: {b['kind']} is published as {BOOT_KINDS[b['kind']]}")
        if not is_hex64(b.get("digest")):
            raise PublishError(f"{where}: digest is not SHA-256 hex")
        f = root / "boot" / b["digest"] / b["file"]
        if not f.is_file():
            raise PublishError(f"{where}: boot/{b['digest']}/{b['file']} missing")
        if sha256(f.read_bytes()) != b["digest"]:
            raise PublishError(f"{where}: boot/{b['digest']}/{b['file']} is not its digest")
    return entry


def verify_signatures(root, entry, ak_image_sign, image_keys):
    """ak-image-sign's verify-only mode over every image."""
    for digest in sorted({img["digest"] for img in entry["images"]}):
        d = pathlib.Path(root) / "images" / digest
        with tempfile.TemporaryDirectory(prefix="publish-verify-") as tmp:
            # ak-image-sign reads DIR/<digest>; give it the objects only.
            copy = pathlib.Path(tmp) / digest
            copy.mkdir()
            for name in OBJECTS:
                (copy / name).write_bytes((d / name).read_bytes())
            p = subprocess.run([ak_image_sign, "--image-keys", image_keys, str(copy)],
                               capture_output=True, check=False)
        if p.returncode != 0:
            raise PublishError(f"images/{digest}: {p.stderr.decode(errors='replace').strip()}")


# ---- stores --------------------------------------------------------------------


class Exists(Exception):
    """A conditional put found the key taken."""


class DirStore:
    """A directory laid out like the bucket."""

    def __init__(self, path):
        self.root = pathlib.Path(path)

    def describe(self, key):
        return f"dir:{self.root}/{key}"

    def get(self, key):
        p = self.root / key
        return p.read_bytes() if p.is_file() else None

    def put(self, key, data, if_none_match=False):
        p = self.root / key
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_bytes(data)
        if if_none_match:
            try:
                os.link(tmp, p)
            except FileExistsError as e:
                raise Exists(key) from e
            finally:
                tmp.unlink()
        else:
            os.replace(tmp, p)


class S3Store:
    """A bucket through the aws s3api CLI."""

    def __init__(self, bucket, prefix, endpoint=None, aws=None, ca_bundle=None):
        self.bucket, self.prefix = bucket, prefix.strip("/")
        self.aws = aws or os.environ.get("KYTHIRA_AWS_CLI", "aws")
        self.endpoint = endpoint
        self.ca_bundle = ca_bundle

    def key(self, key):
        return f"{self.prefix}/{key}" if self.prefix else key

    def describe(self, key):
        return f"s3://{self.bucket}/{self.key(key)}"

    def _call(self, *args):
        argv = [self.aws, "s3api", *args, "--bucket", self.bucket]
        if self.endpoint:
            argv += ["--endpoint-url", self.endpoint]
        if self.ca_bundle:
            argv += ["--ca-bundle", self.ca_bundle]
        try:
            return subprocess.run(argv, capture_output=True, check=False)
        except FileNotFoundError as e:
            raise PublishError(f"{self.aws} not found") from e

    def get(self, key):
        with tempfile.TemporaryDirectory(prefix="publish-get-") as tmp:
            out = pathlib.Path(tmp) / "o"
            p = self._call("get-object", "--key", self.key(key), str(out))
            if p.returncode == 0:
                return out.read_bytes()
        err = p.stderr.decode(errors="replace")
        if "NoSuchKey" in err or "Not Found" in err or "(404)" in err:
            return None
        raise PublishError(f"get {self.describe(key)}: {err.strip()}")

    def put(self, key, data, if_none_match=False):
        with tempfile.TemporaryDirectory(prefix="publish-put-") as tmp:
            body = pathlib.Path(tmp) / "o"
            body.write_bytes(data)
            extra = ["--if-none-match", "*"] if if_none_match else []
            p = self._call("put-object", "--key", self.key(key), "--body", str(body), *extra)
        if p.returncode == 0:
            return
        err = p.stderr.decode(errors="replace")
        if if_none_match and ("PreconditionFailed" in err or "(412)" in err):
            raise Exists(key)
        raise PublishError(f"put {self.describe(key)}: {err.strip()}")


def open_store(ref, endpoint=None, ca_bundle=None):
    if ref.startswith("dir:"):
        return DirStore(ref[4:])
    m = re.fullmatch(r"s3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(/.*)?", ref)
    if not m:
        raise PublishError(f"--store {ref}: neither s3://BUCKET[/PREFIX] nor dir:PATH")
    return S3Store(m.group(1), m.group(2) or "", endpoint, ca_bundle=ca_bundle)


def put_once(store, key, data, log):
    """Write `key` unless it holds `data` already; other bytes are an error."""
    have = store.get(key)
    if have == data:
        log(f"kept {store.describe(key)}")
        return False
    if have is not None:
        raise PublishError(f"{store.describe(key)} holds other bytes")
    try:
        store.put(key, data, if_none_match=True)
    except Exists:
        # Someone wrote it between our read and our put.
        if store.get(key) != data:
            raise PublishError(f"{store.describe(key)} holds other bytes") from None
        log(f"kept {store.describe(key)}")
        return False
    log(f"wrote {store.describe(key)}")
    return True


# ---- metal ---------------------------------------------------------------------


def _hmac(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sigv4_headers(method, url, headers, body, service, region, creds, now):
    """`headers` plus X-Amz-Date (and the session token) and
    Authorization, signed with AWS Signature Version 4 over every header
    given. `url` carries the path and query; `body` is bytes."""
    u = urllib.parse.urlsplit(url)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    out = dict(headers)
    out["Host"] = u.netloc
    out["X-Amz-Date"] = amz_date
    if creds.get("session_token"):
        out["X-Amz-Security-Token"] = creds["session_token"]
    canon = {k.lower(): " ".join(str(v).strip().split()) for k, v in out.items()}
    names = ";".join(sorted(canon))
    query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
    request = "\n".join([method, u.path or "/", query,
                         "".join(f"{k}:{canon[k]}\n" for k in sorted(canon)), names,
                         hashlib.sha256(body).hexdigest()])
    scope = f"{amz_date[:8]}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(request.encode()).hexdigest()])
    key = _hmac(("AWS4" + creds["secret_access_key"]).encode(), amz_date[:8])
    for part in (region, service, "aws4_request"):
        key = _hmac(key, part)
    sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    out["Authorization"] = (f"AWS4-HMAC-SHA256 Credential={creds['access_key_id']}/{scope}, "
                            f"SignedHeaders={names}, Signature={sig}")
    return out


class Metal:
    def __init__(self, url, region, creds, cafile=None):
        self.url, self.region, self.creds = url.rstrip("/") + "/", region, creds
        self.cafile = cafile

    def call(self, operation, body):
        data = json.dumps(body, sort_keys=True).encode()
        headers = sigv4_headers("POST", self.url,
                                {"Content-Type": METAL_CONTENT_TYPE,
                                 "X-Amz-Target": METAL_TARGET + operation},
                                data, "metal", self.region, self.creds,
                                datetime.datetime.now(datetime.timezone.utc))
        headers.pop("Host")
        req = urllib.request.Request(self.url, data=data, headers=headers, method="POST")
        ctx = None
        if self.url.startswith("https:"):
            import ssl
            ctx = ssl.create_default_context(cafile=self.cafile)
        try:
            with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raise PublishError(f"metal {operation}: HTTP {e.code}: "
                               f"{e.read().decode(errors='replace')}") from e
        except (urllib.error.URLError, OSError) as e:
            raise PublishError(f"metal {operation}: {e}") from e


def metal_from_env(url, region, cafile):
    creds = {"access_key_id": os.environ.get("METAL_ACCESS_KEY_ID", ""),
             "secret_access_key": os.environ.get("METAL_SECRET_ACCESS_KEY", ""),
             "session_token": os.environ.get("METAL_SESSION_TOKEN", "")}
    if not creds["access_key_id"] or not creds["secret_access_key"]:
        raise PublishError("--metal needs METAL_ACCESS_KEY_ID and METAL_SECRET_ACCESS_KEY")
    return Metal(url, region, creds, cafile)


# ---- publishing ----------------------------------------------------------------


def image_name(entry, img):
    """The metal image name: fleet, release and role, unique per release."""
    return f"{entry['fleet']}-{entry['number']}-{img['role']}"


def next_number(store):
    """The ledger's next release number: one past the highest entry.

    The ledger is dense (check_number refuses a gap), so this walks up
    by doubling and then bisects, reading O(log N) entries.
    """
    if store.get("v1/releases/1") is None:
        return 1
    lo, hi = 1, 2
    while store.get(f"v1/releases/{hi}") is not None:
        lo, hi = hi, hi * 2
        if hi > 1 << 31:
            raise PublishError("the ledger has no end")
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if store.get(f"v1/releases/{mid}") is None:
            hi = mid
        else:
            lo = mid
    return hi


def check_number(store, entry, ledger_bytes):
    """The number must be the ledger's next, or this very release again."""
    n = entry["number"]
    have = store.get(f"v1/releases/{n}")
    if have is not None:
        if have != ledger_bytes:
            raise PublishError(f"release {n} is already in the ledger with other contents")
        return
    if n > 1 and store.get(f"v1/releases/{n - 1}") is None:
        raise PublishError(f"release {n - 1} is not in the ledger: {n} is not the next number")
    if store.get(f"v1/releases/{n + 1}") is not None:
        raise PublishError(f"release {n + 1} is already in the ledger")


def publish(root, store, metal=None, store_bucket=None, store_prefix="", log=print):
    root = pathlib.Path(root)
    entry = load_release(root)
    ledger = (json.dumps(entry, indent=1, sort_keys=True) + "\n").encode()
    check_number(store, entry, ledger)
    for digest in sorted({img["digest"] for img in entry["images"]}):
        for name in OBJECTS:
            put_once(store, f"v1/images/{digest}/{name}",
                     (root / "images" / digest / name).read_bytes(), log)
    for b in entry.get("boot", []):
        put_once(store, f"v1/boot/{b['digest']}/{b['file']}",
                 (root / "boot" / b["digest"] / b["file"]).read_bytes(), log)
    n = entry["number"]
    try:
        put_once(store, f"v1/releases/{n}", ledger, log)
    except PublishError:
        raise PublishError(f"release {n} was taken by another run") from None
    registered = []
    for img in entry["images"]:
        if img["kind"] != "kythira-host" or metal is None:
            continue
        key = f"v1/images/{img['digest']}/data"
        r = metal.call("PutImage", {
            "Name": image_name(entry, img), "Role": img["role"], "Kind": "linux",
            "S3Bucket": store_bucket, "S3Key": f"{store_prefix}/{key}" if store_prefix else key,
            "Digest": img["digest"], "Pcr11": img["pcr11"]})
        registered.append({"name": image_name(entry, img), "image_id": r.get("ImageId"),
                           "existing": r.get("Existing", False)})
        log(f"metal PutImage {image_name(entry, img)}: image {r.get('ImageId')}")
    settings = {}
    for img in entry["images"]:
        if img["kind"] in ("discovery", "wipe"):
            key = f"v1/images/{img['digest']}/data"
            where = f"{store_bucket}/{store_prefix + '/' if store_prefix else ''}{key}"
            settings[f"KYTHIRA_METAL_{img['kind'].upper()}_IMAGE"] = f"{img['digest']} {where}"
    for b in entry.get("boot", []):
        # metal reads the iPXE binary from a local file
        # (KYTHIRA_METAL_IPXE_BINARY): this says which object to fetch.
        if b["kind"] not in METAL_BOOT_SETTINGS:
            continue
        key = f"v1/boot/{b['digest']}/{b['file']}"
        where = f"{store_bucket}/{store_prefix + '/' if store_prefix else ''}{key}"
        settings[METAL_BOOT_SETTINGS[b["kind"]]] = f"{b['digest']} {where}"
    return {
        "fleet": entry["fleet"],
        "number": n,
        "releases": [{"kind": img["kind"], "service": img.get("service") or img.get("role", ""),
                      "digest": img["digest"], "release_sha256": img["release_sha256"]}
                     for img in entry["images"]],
        "metal_images": registered,
        "metal_settings": settings,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("release_dir", nargs="?")
    ap.add_argument("--next-number", action="store_true",
                    help="print the ledger's next release number and publish nothing")
    ap.add_argument("--store", required=True, help="s3://BUCKET[/PREFIX] or dir:PATH")
    ap.add_argument("--endpoint-url", help="the fleet's S3 endpoint (Kythira S3)")
    ap.add_argument("--ca-bundle", help="CA bundle for the store's endpoint (a fleet's own CA)")
    ap.add_argument("--metal", help="metal's admin API URL; leave out to skip PutImage")
    ap.add_argument("--metal-region", default="us-east-1")
    ap.add_argument("--metal-ca", help="CA bundle for metal's admin API")
    ap.add_argument("--ak-image-sign", help="check every signature with this ak-image-sign")
    ap.add_argument("--image-keys", help="the fleet's image keys, AK_HELM_IMAGE_KEYS format")
    ap.add_argument("--out", help="write the result JSON here as well as to stdout")
    a = ap.parse_args(argv)
    try:
        if bool(a.ak_image_sign) != bool(a.image_keys):
            raise PublishError("--ak-image-sign and --image-keys go together")
        store = open_store(a.store, a.endpoint_url, a.ca_bundle)
        if a.next_number:
            if a.release_dir:
                raise PublishError("--next-number takes no release directory")
            print(next_number(store))
            return 0
        if not a.release_dir:
            raise PublishError("a release directory is required")
        bucket = store.bucket if isinstance(store, S3Store) else "local"
        prefix = store.prefix if isinstance(store, S3Store) else ""
        if a.ak_image_sign:
            verify_signatures(a.release_dir, load_release(a.release_dir), a.ak_image_sign,
                              a.image_keys)
        metal = metal_from_env(a.metal, a.metal_region, a.metal_ca) if a.metal else None
        result = publish(a.release_dir, store, metal, bucket, prefix,
                         log=lambda m: print(f"publish: {m}", file=sys.stderr))
    except PublishError as e:
        print(f"publish: {e}", file=sys.stderr)
        return 1
    text = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if a.out:
        pathlib.Path(a.out).write_text(text)
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
