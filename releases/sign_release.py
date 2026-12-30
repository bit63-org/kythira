#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""The release pipeline's sign stage (.kiro/specs/image-release-pipeline/
Requirement 4, task 7): turns a build (build-images.sh's output and its
build-manifest.json) into the signed release directory publish.py takes.

In Requirement 4's order, per image:

  1. a UKI (discovery, wipe, kythira-host) is Secure Boot signed with
     the fleet's db key (sb_sign.py, the key in KMS or a test file) and
     checked with sbverify against the profile's db certificate;
     service VM images are not booted by firmware and stay as built;
     metal's iPXE binary (kind ipxe) is Secure Boot signed the same way
     and is not packed: UEFI HTTP Boot loads it straight from the boot
     node, which no helm or hull ever reads a descriptor for, so it goes
     to DIR/boot/<SHA-256 of the signed file>/snponly.efi and the
     release's "boot" list instead of images/;
  2. the result is packed with antikythera's ak-image-pack --host
     (kind, service, release number, channel, minimum firmware, key ID);
  3. the descriptor's and the release's signed bytes, which
     ak-image-sign prints, are signed with the fleet's image key
     (kms_sign.py) and written in by ak-image-sign, which checks them
     with antikythera's own decoders and verifier against the profile's
     image keys, the service marker included, before it writes.

The output, DIR/release.json, DIR/images/<digest>/{data,manifest,
descriptor,release} and DIR/boot/<digest>/snponly.efi, is what
publish.py publishes; nothing here writes
outside DIR or holds a store credential.

Discovery and wipe are one file. v1/images/<digest>/ holds one
descriptor per file, so the file is packed once, as discovery, and the
wipe entry names the same objects: metal boots both from its node
settings by digest and PCR 11 and reads no descriptor (design open
question 4). Two other kinds sharing a file are refused.
"""

import argparse
import datetime
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kms_sign  # noqa: E402
import sb_sign  # noqa: E402

UKI_KINDS = ("discovery", "wipe", "kythira-host")
# Firmware loads these directly: Secure Boot signed, never packed.
BOOT_KINDS = {"ipxe": "snponly.efi"}
PACK_KINDS = ("discovery", "kythira-host", "service-vm")
HOST_ROLES = {"kythira-host-khold": "khold", "kythira-host-s3": "s3_storage"}


class SignReleaseError(Exception):
    pass


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def run(argv):
    try:
        p = subprocess.run(argv, capture_output=True, check=False)
    except FileNotFoundError as e:
        raise SignReleaseError(f"{argv[0]} not found") from e
    if p.returncode != 0:
        raise SignReleaseError(f"{pathlib.Path(argv[0]).name}: "
                               f"{p.stderr.decode(errors='replace').strip()}")
    return p.stdout


def load_build(build_dir, profile):
    m = json.loads((pathlib.Path(build_dir) / "build-manifest.json").read_text())
    if m.get("format") != 1:
        raise SignReleaseError("build-manifest.json: format is not 1")
    if m.get("fleet") != profile["fleet"]:
        raise SignReleaseError(f"the build is for fleet {m.get('fleet')}, "
                               f"the profile for {profile['fleet']}")
    if m.get("profile") != profile["digest"]:
        raise SignReleaseError("the build was made from another profile than this one")
    by_file = {}
    for img in m["images"]:
        if img["kind"] not in UKI_KINDS + ("service-vm",) + tuple(BOOT_KINDS):
            raise SignReleaseError(f"{img['name']}: kind {img['kind']} is not signed here")
        by_file.setdefault(img["file"], []).append(img)
    for file, imgs in by_file.items():
        kinds = sorted(i["kind"] for i in imgs)
        if len(imgs) > 1 and kinds != ["discovery", "wipe"]:
            raise SignReleaseError(f"{file} is listed as {', '.join(kinds)}: only discovery "
                                   "and wipe may share a file")
    return m


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def secure_boot_sign(data, db_key, db_cert, epoch, sbverify, aws):
    # One kms:Sign (or file key) call per UKI: the audit counts them.
    signed = sb_sign.sign_pe(data, db_key, db_cert, epoch, aws)
    if sbverify:
        with tempfile.TemporaryDirectory(prefix="sign-release-sbverify-") as tmp:
            img, cert = pathlib.Path(tmp) / "img.efi", pathlib.Path(tmp) / "db.pem"
            img.write_bytes(signed)
            cert.write_bytes(db_cert)
            run([sbverify, "--cert", str(cert), str(img)])
    return signed


def pack(ak_bin, data_path, kind, service, number, key_id, channel, min_firmware, out):
    """ak-image-pack --host into a fresh directory; the image's directory."""
    before = set(out.iterdir())
    argv = [str(pathlib.Path(ak_bin) / "ak-image-pack"), "--host", "--out", str(out),
            "--image-version", str(number), "--signing-key-id", str(key_id),
            "--kind", kind, "--channel", str(channel), "--min-firmware", str(min_firmware)]
    if service:
        argv += ["--service", service]
    run(argv + [str(data_path)])
    made = [p for p in out.iterdir() if p not in before and p.is_dir()]
    if len(made) != 1:
        raise SignReleaseError(f"ak-image-pack made {len(made)} directories, not one")
    return made[0]


def sign_records(ak_bin, image_dir, image_key, image_keys, aws):
    tool = str(pathlib.Path(ak_bin) / "ak-image-sign")
    sigs = {}
    for record in ("descriptor", "release"):
        msg = run([tool, "--signed-bytes", record, str(image_dir)])
        sig = image_dir.parent / f"{image_dir.name}.{record}.sig"
        sig.write_bytes(kms_sign.sign(image_key, msg, "ed25519", aws))
        sigs[record] = sig
    run([tool, "--image-keys", image_keys, "--sig-descriptor", str(sigs["descriptor"]),
         "--sig-release", str(sigs["release"]), str(image_dir)])
    for s in sigs.values():
        s.unlink()


def sign_release(a, profile, log=print):
    build = pathlib.Path(a.build)
    m = load_build(build, profile)
    epoch = a.epoch if a.epoch is not None else m["epoch"]
    channels = profile["channels"]
    if a.channel not in channels:
        raise SignReleaseError(f"channel {a.channel} is not one of the fleet's "
                               f"({', '.join(sorted(channels))})")
    channel, key_id = channels[a.channel], profile["signing-key-id"]
    # Requirement 9.4: never sign with a retired key, and only with one
    # the fleet's hosts know (fleet_profile.py checks both too; a hand-made
    # profile must not get past this stage either).
    if key_id in profile.get("retired-key-ids", []):
        raise SignReleaseError(f"image key {key_id} is retired")
    known = [k.split(":", 1)[0] for k in profile["image-keys"].split(";") if k]
    if str(key_id) not in known:
        raise SignReleaseError(f"image key {key_id} is not one of the profile's image keys")
    db_cert = profile["db-cert"].encode()
    out = pathlib.Path(a.out)
    if out.exists() and any(out.iterdir()):
        raise SignReleaseError(f"{out} is not empty")
    (out / "images").mkdir(parents=True, exist_ok=True)
    boot = []

    signed_files = {}   # build file -> (signed path, digest, image dir)
    entries = []
    # What the weekly audit matches CloudTrail's Sign events against
    # (Requirement 8.4): when this stage signed, and how many signatures
    # each key made. sb_sign and kms_sign make exactly one Sign call per
    # signature; public keys come from GetPublicKey, which is not Sign.
    signing = {"started": now_utc(), "calls": {"image": 0, "db": 0}}
    with tempfile.TemporaryDirectory(prefix="sign-release-") as tmp:
        tmp = pathlib.Path(tmp)
        packs = tmp / "packs"
        packs.mkdir()
        # Packed kinds first, so wipe finds discovery's objects.
        order = sorted(m["images"], key=lambda i: i["kind"] == "wipe")
        for img in order:
            name, kind, file = img["name"], img["kind"], img["file"]
            if kind in BOOT_KINDS:
                data = (build / file).read_bytes()
                if sha256(data) != img["sha256"]:
                    raise SignReleaseError(f"{name}: {file} is not the build's SHA-256")
                log(f"{name}: Secure Boot signing")
                data = secure_boot_sign(data, a.db_key, db_cert, epoch, a.sbverify, a.aws)
                signing["calls"]["db"] += 1
                digest = sha256(data)
                dest = out / "boot" / digest
                dest.mkdir(parents=True)
                (dest / BOOT_KINDS[kind]).write_bytes(data)
                boot.append({"kind": kind, "name": name, "digest": digest,
                             "file": BOOT_KINDS[kind], "unsigned_sha256": img["sha256"]})
                continue
            if kind == "wipe":
                digest, image_dir = signed_files[file][1:]
            else:
                data = (build / file).read_bytes()
                if sha256(data) != img["sha256"]:
                    raise SignReleaseError(f"{name}: {file} is not the build's SHA-256")
                if kind in UKI_KINDS:
                    log(f"{name}: Secure Boot signing")
                    data = secure_boot_sign(data, a.db_key, db_cert, epoch, a.sbverify, a.aws)
                    signing["calls"]["db"] += 1
                path = tmp / f"{name}.img"
                path.write_bytes(data)
                service = img.get("service") if kind == "service-vm" else None
                log(f"{name}: packing as {kind}{' ' + service if service else ''}")
                image_dir = pack(a.ak_bin, path, kind, service, a.number, key_id, channel,
                                 profile.get("min-firmware", 0), packs)
                digest = image_dir.name
                if digest != sha256(data):
                    raise SignReleaseError(f"{name}: packed as {digest}, not its SHA-256")
                log(f"{name}: signing descriptor and release")
                signing["calls"]["image"] += 2
                sign_records(a.ak_bin, image_dir, a.image_key, profile["image-keys"], a.aws)
                signed_files[file] = (path, digest, image_dir)
                dest = out / "images" / digest
                dest.mkdir()
                for obj in ("data", "manifest", "descriptor", "release"):
                    shutil.copyfile(image_dir / obj, dest / obj)
            dest = out / "images" / digest
            e = {"kind": kind, "name": name, "digest": digest, "key_id": key_id,
                 "descriptor_sha256": sha256((dest / "descriptor").read_bytes()),
                 "release_sha256": sha256((dest / "release").read_bytes())}
            if kind == "service-vm":
                e["service"] = img["service"]
                e["pcr13_digest"] = img["pcr"]["pcr13-digest"]
            else:
                e["pcr11"] = img["pcr"]["pcr11"]
            if kind == "kythira-host":
                if name not in HOST_ROLES:
                    raise SignReleaseError(f"{name}: no metal role for this Kythira host image")
                e["role"] = HOST_ROLES[name]
            entries.append(e)

    # Back in the build's order.
    rank = {img["name"]: i for i, img in enumerate(m["images"])}
    entries.sort(key=lambda e: rank[e["name"]])
    entry = {"format": 1, "fleet": profile["fleet"], "number": a.number,
             "channel": a.channel, "epoch": epoch, "kythira": a.kythira,
             "antikythera": a.antikythera, "profile": profile["digest"],
             "toolchain": m.get("toolchain", {}), "images": entries, "boot": boot,
             "signing": {**signing, "finished": now_utc(),
                         "image_key": a.image_key, "db_key": a.db_key},
             "approver": a.approver, "run": a.run}
    (out / "release.json").write_text(json.dumps(entry, indent=1, sort_keys=True) + "\n")
    return entry


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--build", required=True, help="build-images.sh's --out")
    ap.add_argument("--profile", required=True, help="the resolved fleet profile (JSON)")
    ap.add_argument("--number", required=True, type=int, help="the release number (ledger's next)")
    ap.add_argument("--channel", required=True, help="the rollout channel's name")
    ap.add_argument("--image-key", required=True, help="kms:KEY or file:PATH (Ed25519)")
    ap.add_argument("--db-key", required=True, help="kms:KEY or file:PATH (RSA, db certificate's)")
    ap.add_argument("--ak-bin", required=True, help="antikythera's ak-image-pack and ak-image-sign")
    ap.add_argument("--out", required=True)
    ap.add_argument("--kythira", required=True, help="the kythira commit")
    ap.add_argument("--antikythera", required=True, help="the antikythera commit")
    ap.add_argument("--approver", required=True, help="who approved the release")
    ap.add_argument("--run", required=True, help="the workflow run's URL")
    ap.add_argument("--epoch", type=int, help="Secure Boot signing time (default: the build's)")
    ap.add_argument("--sbverify", default="sbverify",
                    help="sbverify to check each UKI with; '' to skip (local checks only)")
    ap.add_argument("--aws", help="the aws CLI (default: KYTHIRA_AWS_CLI or aws)")
    a = ap.parse_args(argv)
    try:
        if a.number < 1:
            raise SignReleaseError("--number is a positive integer")
        profile = json.loads(pathlib.Path(a.profile).read_text())
        entry = sign_release(a, profile,
                             log=lambda msg: print(f"sign-release: {msg}", file=sys.stderr))
    except (SignReleaseError, kms_sign.SignError, sb_sign.SbSignError, OSError,
            ValueError, KeyError) as e:
        print(f"sign-release: {e}", file=sys.stderr)
        return 1
    print(json.dumps({"number": entry["number"], "images": len(entry["images"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
