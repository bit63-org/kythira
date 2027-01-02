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

antikythera's images, when the build holds them (BUILD/ak/, antikythera's
release/build-images.sh with its own build-manifest.json), are signed in
the same order, and three of them hold images signed here, so they are
signed last (antikythera host-model-profiles task 13, this spec's task
7c):

  4. the inner images first: hull.efi and the card's two UKIs are Secure
     Boot signed (hull is also packed and signed as kind hull; the
     card's UKIs are only parts), the helm guest's and storage VM's
     images packed and their descriptor and release signed;
  5. antikythera's release/assemble.sh runs over the build's parts
     twice, in the release builder (--assemble, the command that runs
     it there): once unsigned, which must make the bytes the build
     made, so the builder here is the build's, and once with the signed
     parts and kythira's signed service VM images, which makes the
     images that hold them;
  6. those are signed like any other: the hull-storage UKI Secure Boot
     signed and packed as kind hull, the card container packed as kind
     card, the kvm installer Secure Boot signed and put beside iPXE in
     DIR/boot/ (metal's boot layer serves it, no helm reads a
     descriptor for it).

The output, DIR/release.json, DIR/images/<digest>/{data,manifest,
descriptor,release} and DIR/boot/<digest>/<file>, is what publish.py
publishes; nothing here writes outside DIR or holds a store credential.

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
import re
import shlex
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
BOOT_KINDS = {"ipxe": "snponly.efi", "installer": "installer.efi"}
PACK_KINDS = ("discovery", "kythira-host", "service-vm")
HOST_ROLES = {"kythira-host-khold": "khold", "kythira-host-s3": "s3_storage"}
SERVICE_VMS = {"service-vm-khold": "khold", "service-vm-s3": "s3_storage"}

# antikythera's build (BUILD/ak/build-manifest.json): what each image is
# and how it is signed. "inner" ones are signed before the assembly and
# handed to it under the file name release/assemble.sh --signed reads;
# "assemble" ones are what it makes (their build entries are of the
# unsigned assembly, which must come out the same here).
AK_IMAGES = {
    # name: (kind, how, signed part name for assemble.sh)
    "hull": ("hull", "uki", "hull.efi"),
    "helm-guest": ("helm-guest", "vm", "helm-guest.raw.akhi.raw"),
    "storage-vm": ("storage-vm", "vm", "storage-vm.raw.akhi.raw"),
    "card-uki-a": ("card-uki", "part-uki", "uki-a.efi"),
    "card-uki-b": ("card-uki", "part-uki", "uki-b.efi"),
    "card-root": ("card-root", "part", None),
    "hull-storage": ("hull", "uki", None),
    "installer": ("installer", "boot", None),
    "card": ("card", "packed", None),
}
# The images release/assemble.sh makes. A kvm installer is one per
# server model (installer-<model>), so it is known by its kind.
AK_ASSEMBLED = ("hull-storage", "card")


def ak_spec(name):
    """AK_IMAGES' entry for NAME: installer-<model> is an installer."""
    if re.fullmatch(r"installer(-[a-z0-9][a-z0-9_-]*)?", name):
        return AK_IMAGES["installer"]
    return AK_IMAGES.get(name)


def ak_assembled(name):
    return name in AK_ASSEMBLED or ak_spec(name) == AK_IMAGES["installer"]


def assembled_path(img):
    """Where assemble.sh --out leaves IMG: its build file is
    assembled/<name>/<file>, the same path under the build's --out."""
    rel = pathlib.PurePosixPath(img["file"])
    if rel.parts[:2] != ("assembled", img["name"]) or len(rel.parts) != 3:
        raise SignReleaseError(f"antikythera's {img['name']}: {img['file']} is not "
                               f"assembled/{img['name']}/<file>")
    return pathlib.PurePosixPath(*rel.parts[1:])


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


def read_manifest(build_dir, profile, what="the build"):
    m = json.loads((pathlib.Path(build_dir) / "build-manifest.json").read_text())
    if m.get("format") != 1:
        raise SignReleaseError(f"{what}'s build-manifest.json: format is not 1")
    if m.get("fleet") != profile["fleet"]:
        raise SignReleaseError(f"{what} is for fleet {m.get('fleet')}, "
                               f"the profile for {profile['fleet']}")
    if m.get("profile") != profile["digest"]:
        raise SignReleaseError(f"{what} was made from another profile than this one")
    return m


def load_ak_build(ak_dir, profile, epoch):
    """antikythera's manifest, checked: only the images AK_IMAGES knows,
    each as its kind, the assembled ones marked so, the same epoch."""
    m = read_manifest(ak_dir, profile, "antikythera's build")
    if m.get("repository") != "antikythera":
        raise SignReleaseError("antikythera's build-manifest.json is not antikythera's")
    if m.get("epoch") != epoch:
        raise SignReleaseError(f"antikythera's build has epoch {m.get('epoch')}, "
                               f"kythira's {epoch}")
    names = set()
    for img in m["images"]:
        name = img["name"]
        spec = ak_spec(name)
        if spec is None:
            raise SignReleaseError(f"antikythera's {name}: not an image this stage signs")
        if img["kind"] != spec[0]:
            raise SignReleaseError(f"antikythera's {name}: kind {img['kind']}, not {spec[0]}")
        if bool(img.get("assemble")) != ak_assembled(name):
            raise SignReleaseError(
                f"antikythera's {name}: " + ("not marked assemble, but it holds signed images"
                                             if ak_assembled(name) else
                                             "marked assemble, but it is built, not assembled"))
        if ak_assembled(name):
            assembled_path(img)
        if name in names:
            raise SignReleaseError(f"antikythera's {name} is listed twice")
        names.add(name)
    if "card" in names and not {"card-uki-a", "card-uki-b", "card-root"} <= names:
        raise SignReleaseError("antikythera's card is listed without both its UKIs and its root")
    if "hull-storage" in names and "storage-vm" not in names:
        raise SignReleaseError("antikythera's hull-storage is listed without the storage VM")
    if any(ak_spec(n)[0] == "installer" for n in names) and not {"hull", "helm-guest"} <= names:
        raise SignReleaseError("antikythera's installer is listed without hull and the helm guest")
    return m


def load_build(build_dir, profile):
    m = read_manifest(build_dir, profile)
    by_file = {}
    for img in m["images"]:
        if img["kind"] not in UKI_KINDS + ("service-vm",) + tuple(BOOT_KINDS) \
                or img["kind"] == "installer":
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


class Signer:
    """One release's signing: the keys, the counts the audit matches, and
    the images packed so far."""

    def __init__(self, a, profile, epoch, out, packs, log):
        self.a, self.profile, self.epoch, self.out, self.packs = a, profile, epoch, out, packs
        self.log = log
        self.channel = profile["channels"][a.channel]
        self.key_id = profile["signing-key-id"]
        self.db_cert = profile["db-cert"].encode()
        self.calls = {"image": 0, "db": 0}

    def secure_boot(self, name, data):
        self.log(f"{name}: Secure Boot signing")
        signed = secure_boot_sign(data, self.a.db_key, self.db_cert, self.epoch,
                                  self.a.sbverify, self.a.aws)
        self.calls["db"] += 1
        return signed

    def pack_and_sign(self, name, path, kind, service=None):
        """Packs PATH as KIND, signs its descriptor and release, copies the
        four objects to OUT/images/<digest>/; the image directory."""
        log = self.log
        log(f"{name}: packing as {kind}{' ' + service if service else ''}")
        image_dir = pack(self.a.ak_bin, path, kind, service, self.a.number, self.key_id,
                         self.channel, self.profile.get("min-firmware", 0), self.packs)
        if image_dir.name != sha256(path.read_bytes()):
            raise SignReleaseError(f"{name}: packed as {image_dir.name}, not its SHA-256")
        log(f"{name}: signing descriptor and release")
        self.calls["image"] += 2
        sign_records(self.a.ak_bin, image_dir, self.a.image_key, self.profile["image-keys"],
                     self.a.aws)
        dest = self.out / "images" / image_dir.name
        dest.mkdir()
        for obj in ("data", "manifest", "descriptor", "release"):
            shutil.copyfile(image_dir / obj, dest / obj)
        return image_dir

    def entry(self, name, kind, digest):
        dest = self.out / "images" / digest
        return {"kind": kind, "name": name, "digest": digest, "key_id": self.key_id,
                "descriptor_sha256": sha256((dest / "descriptor").read_bytes()),
                "release_sha256": sha256((dest / "release").read_bytes())}

    def boot_file(self, name, kind, data, unsigned_sha256, label=None):
        """A firmware-loaded binary: Secure Boot signed, never packed."""
        data = self.secure_boot(label or name, data)
        digest = sha256(data)
        dest = self.out / "boot" / digest
        # Two models' installers may be the same bytes: one object.
        dest.mkdir(parents=True, exist_ok=True)
        (dest / BOOT_KINDS[kind]).write_bytes(data)
        return {"kind": kind, "name": name, "digest": digest, "file": BOOT_KINDS[kind],
                "unsigned_sha256": unsigned_sha256}


def built(build, img):
    """The build's bytes for IMG, held to its manifest's SHA-256."""
    data = (pathlib.Path(build) / img["file"]).read_bytes()
    if sha256(data) != img["sha256"]:
        raise SignReleaseError(f"{img['name']}: {img['file']} is not the build's SHA-256")
    return data


def run_assemble(assemble, ak_build, out, signed=None, service_vms=(), log=print):
    """antikythera's release/assemble.sh, through the command that runs it
    in the release builder."""
    argv = shlex.split(assemble) + ["--build", str(ak_build), "--out", str(out)]
    if signed is not None:
        argv += ["--signed", str(signed)]
    for service, image, descriptor in service_vms:
        argv += ["--service-vm", service, str(image), str(descriptor)]
    log(f"assembling {'from the signed parts' if signed else 'again, unsigned'}")
    try:
        p = subprocess.run(argv, capture_output=True, check=False)
    except FileNotFoundError as e:
        raise SignReleaseError(f"--assemble: {argv[0]} not found") from e
    if p.returncode != 0:
        tail = p.stderr.decode(errors="replace").strip().splitlines()[-20:]
        raise SignReleaseError("release/assemble.sh failed:\n" + "\n".join(tail))


def check_reassembly(ak_manifest, again):
    """The unsigned assembly here must be the build's bytes: then the
    builder that assembles the signed parts is the one the two pools
    compared, and only the signed parts differ."""
    for img in ak_manifest["images"]:
        if not ak_assembled(img["name"]):
            continue
        path = pathlib.Path(again) / assembled_path(img)
        if not path.is_file():
            raise SignReleaseError(f"antikythera's {img['name']}: assemble.sh made no {path.name}")
        if sha256(path.read_bytes()) != img["sha256"]:
            raise SignReleaseError(f"antikythera's {img['name']}: assembled again unsigned it is "
                                   "not the build's bytes, so this is not the build's builder")


def sign_antikythera(signer, ak_build, m, assemble, service_vms, tmp):
    """Steps 4-6 of the module docstring; (entries, boot entries)."""
    log = signer.log
    images = {img["name"]: img for img in m["images"]}
    signed = tmp / "ak-signed"
    signed.mkdir()
    entries, boot = [], []

    # 4. The inner images.
    for name, img in images.items():
        kind, how, part = ak_spec(name)
        if how not in ("uki", "vm", "part-uki") or ak_assembled(name):
            continue
        data = built(ak_build, img)
        if how in ("uki", "part-uki"):
            data = signer.secure_boot(f"antikythera {name}", data)
        if how == "part-uki":
            (signed / part).write_bytes(data)
            continue
        path = tmp / f"ak-{name}.img"
        path.write_bytes(data)
        image_dir = signer.pack_and_sign(f"antikythera {name}", path, kind)
        e = signer.entry(name, kind, image_dir.name)
        if how == "uki":
            (signed / part).write_bytes(data)
            e["pcr11"] = img["pcr"]["pcr11"]
        else:
            # What hull and helm read beside the image: the signed
            # descriptor, under the name assemble.sh --signed takes.
            shutil.copyfile(image_dir / "descriptor", signed / part)
            e["pcr13_digest"] = img["pcr"]["pcr13-digest"]
        entries.append(e)

    wanted = [n for n in images if ak_assembled(n)]
    if not wanted:
        return entries, boot
    if not assemble:
        raise SignReleaseError(f"antikythera's build has {', '.join(wanted)} to assemble: "
                               "--assemble is required")
    # 5. Assembled again unsigned (must be the build's bytes), then from
    # the signed parts, with kythira's signed service VMs for the
    # installer's payload.
    again = tmp / "ak-again"
    run_assemble(assemble, ak_build, again, log=log)
    check_reassembly(m, again)
    assembled = tmp / "ak-assembled"
    run_assemble(assemble, ak_build, assembled, signed, service_vms, log=log)

    # 6. What holds them.
    for name in wanted:
        img = images[name]
        path = assembled / assembled_path(img)
        if not path.is_file():
            raise SignReleaseError(f"antikythera's {name}: assemble.sh --signed made no "
                                   f"{path.name}")
        kind, how, _ = ak_spec(name)
        pcr11 = None
        if path.suffix == ".efi":
            pcr11 = (path.parent / "pcr11").read_text().split()[0]
        if how == "boot":
            b = signer.boot_file(name, kind, path.read_bytes(), img["sha256"],
                                 label=f"antikythera {name}")
            b["pcr11"] = pcr11
            boot.append(b)
            continue
        if how == "uki":
            data = signer.secure_boot(f"antikythera {name}", path.read_bytes())
            path = tmp / f"ak-{name}.img"
            path.write_bytes(data)
        image_dir = signer.pack_and_sign(f"antikythera {name}", path, kind)
        e = signer.entry(name, kind, image_dir.name)
        if pcr11:
            e["pcr11"] = pcr11
        entries.append(e)
    return entries, boot


def sign_release(a, profile, log=print):
    build = pathlib.Path(a.build)
    m = load_build(build, profile)
    epoch = a.epoch if a.epoch is not None else m["epoch"]
    ak_build = build / "ak"
    ak = None
    if (ak_build / "build-manifest.json").is_file():
        ak = load_ak_build(ak_build, profile, m["epoch"])
    channels = profile["channels"]
    if a.channel not in channels:
        raise SignReleaseError(f"channel {a.channel} is not one of the fleet's "
                               f"({', '.join(sorted(channels))})")
    key_id = profile["signing-key-id"]
    # Requirement 9.4: never sign with a retired key, and only with one
    # the fleet's hosts know (fleet_profile.py checks both too; a hand-made
    # profile must not get past this stage either).
    if key_id in profile.get("retired-key-ids", []):
        raise SignReleaseError(f"image key {key_id} is retired")
    known = [k.split(":", 1)[0] for k in profile["image-keys"].split(";") if k]
    if str(key_id) not in known:
        raise SignReleaseError(f"image key {key_id} is not one of the profile's image keys")
    out = pathlib.Path(a.out)
    if out.exists() and any(out.iterdir()):
        raise SignReleaseError(f"{out} is not empty")
    (out / "images").mkdir(parents=True, exist_ok=True)
    boot = []

    signed_files = {}   # build file -> image dir
    entries = []
    # What the weekly audit matches CloudTrail's Sign events against
    # (Requirement 8.4): when this stage signed, and how many signatures
    # each key made. sb_sign and kms_sign make exactly one Sign call per
    # signature; public keys come from GetPublicKey, which is not Sign.
    started = now_utc()
    with tempfile.TemporaryDirectory(prefix="sign-release-") as tmp:
        tmp = pathlib.Path(tmp)
        packs = tmp / "packs"
        packs.mkdir()
        signer = Signer(a, profile, epoch, out, packs, log)
        service_vms = []    # (service, image, signed descriptor) for the installer
        # Packed kinds first, so wipe finds discovery's objects.
        order = sorted(m["images"], key=lambda i: i["kind"] == "wipe")
        for img in order:
            name, kind, file = img["name"], img["kind"], img["file"]
            if kind in BOOT_KINDS:
                boot.append(signer.boot_file(name, kind, built(build, img), img["sha256"]))
                continue
            if kind == "wipe":
                image_dir = signed_files[file]
            else:
                data = built(build, img)
                if kind in UKI_KINDS:
                    data = signer.secure_boot(name, data)
                path = tmp / f"{name}.img"
                path.write_bytes(data)
                service = img.get("service") if kind == "service-vm" else None
                image_dir = signer.pack_and_sign(name, path, kind, service)
                signed_files[file] = image_dir
                if kind == "service-vm":
                    service_vms.append((service, build / file, out / "images" /
                                        image_dir.name / "descriptor"))
            e = signer.entry(name, kind, image_dir.name)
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
        if ak is not None:
            ak_entries, ak_boot = sign_antikythera(signer, ak_build, ak, a.assemble,
                                                   sorted(service_vms), tmp)
            rank = {img["name"]: i for i, img in enumerate(ak["images"])}
            entries += sorted(ak_entries, key=lambda e: rank[e["name"]])
            boot += ak_boot

    entry = {"format": 1, "fleet": profile["fleet"], "number": a.number,
             "channel": a.channel, "epoch": epoch, "kythira": a.kythira,
             "antikythera": a.antikythera, "profile": profile["digest"],
             "toolchain": m.get("toolchain", {}), "images": entries, "boot": boot,
             "signing": {"started": started, "calls": signer.calls, "finished": now_utc(),
                         "image_key": a.image_key, "db_key": a.db_key},
             "approver": a.approver, "run": a.run}
    if ak is not None:
        entry["antikythera_toolchain"] = ak.get("toolchain", {})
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
    ap.add_argument("--assemble", default="",
                    help="the command that runs antikythera's release/assemble.sh in the "
                         "release builder (needed when BUILD/ak has images to assemble); "
                         "split like a shell would, then given --build/--out/--signed")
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
