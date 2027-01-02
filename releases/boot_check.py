#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Boots a signed release's UKIs under Secure Boot (.kiro/specs/
image-release-pipeline/ Requirement 6, task 7b).

For each UKI of sign_release.py's output (every image whose release.json
entry carries a predicted PCR 11), two QEMU boots with OVMF's Secure
Boot build and swtpm, from a local disk, no network:

  1. with the fleet's db certificate enrolled: the firmware must run the
     image, the kernel must come up locked down, and the image's init
     must print the PCR 11 the build predicted, read from the TPM;
  2. with another db certificate enrolled: the firmware must refuse it,
     so the image's signature is what let it boot.

The init needs a provisioning file before it reads the TPM, so the disk
carries a discovery one beside the UKI (systemd-stub passes
BOOTX64.EFI.extra.d/*.cred to it as /.extra/credentials/). Its boot URL
leads nowhere: the check stops once the PCR line is out.

antikythera's hull UKIs (kind hull: hull, and hull-storage, which holds
the storage VM) are booted the same way: hull-init prints the same PCR 11
line before it reads its provisioning, so the kythira provisioning file
beside them does no harm. The card's images are arm64 and the kvm
installer (in boot/, not images/) writes a disk, so neither is booted
here; antikythera's harbor cases boot them.

Service VM images (no UKI) are not booted here; the metal workflow's
service VM checks boot them.

Exit status: 0 every check passed, 1 a check failed, 2 the inputs are
wrong or a tool is missing.
"""

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time

OVMF_CODE = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"
OVMF_VARS = "/usr/share/OVMF/OVMF_VARS_4M.fd"
OWNER = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
MAC = "52:54:00:12:34:56"
PROVISIONING = (
    "kythira-metal-discovery 1\n"
    f"mac {MAC}\n"
    "boot_node bn-boot-check\n"
    "boot_url https://192.0.2.1:8443\n"
)
INIT = "kythira-metal-image: "
# The init that prints the PCR 11 line, by kind: hull's is hull-init.
INITS = {"hull": "hull-init: "}


class CheckError(Exception):
    pass


class InputError(Exception):
    pass


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, **kw)


def ovmf_vars(d, name, db_cert):
    """OVMF variables with a fresh PK and KEK, `db_cert` in db, Secure
    Boot on."""
    pk_key, pk = d / f"{name}-pk.key", d / f"{name}-pk.pem"
    run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", f"/CN=boot-check {name} PK", "-keyout", str(pk_key), "-out", str(pk)])
    out = d / f"{name}-vars.fd"
    run(["virt-fw-vars", "--input", OVMF_VARS, "--output", str(out),
         "--set-pk", OWNER, str(pk), "--add-kek", OWNER, str(pk),
         "--add-db", OWNER, str(db_cert), "--secure-boot"])
    return out


def disk(d, uki):
    """A FAT directory QEMU presents as a disk: the UKI as the removable
    media boot path and the provisioning file beside it."""
    esp = d / "esp"
    if esp.exists():
        shutil.rmtree(esp)
    boot = esp / "EFI" / "BOOT"
    (boot / "BOOTX64.EFI.extra.d").mkdir(parents=True)
    shutil.copyfile(uki, boot / "BOOTX64.EFI")
    (boot / "BOOTX64.EFI.extra.d" / "provisioning.cred").write_text(PROVISIONING)
    return esp


def boot(d, esp, vars_fd, seconds, done):
    """Boots until `done(console)` is true, the VM stops or `seconds`
    pass; returns the console text."""
    vars_copy = d / "vars-run.fd"
    shutil.copyfile(vars_fd, vars_copy)
    tpm_dir = d / "tpm"
    if tpm_dir.exists():
        shutil.rmtree(tpm_dir)
    tpm_dir.mkdir()
    sock = d / "swtpm.sock"
    tpm = subprocess.Popen(
        ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={tpm_dir}",
         "--ctrl", f"type=unixio,path={sock}", "--terminate"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        if sock.exists():
            break
        time.sleep(0.1)
    accel = (["-accel", "kvm"] if os.access("/dev/kvm", os.R_OK | os.W_OK)
             else ["-accel", "tcg"])
    cmd = [
        "qemu-system-x86_64", *accel, "-machine", "q35,smm=on", "-cpu", "max",
        "-m", "1024", "-smp", "2", "-nographic", "-no-reboot",
        "-global", "driver=cfi.pflash01,property=secure,value=on",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={OVMF_CODE}",
        "-drive", f"if=pflash,format=raw,unit=1,file={vars_copy}",
        "-chardev", f"socket,id=chrtpm,path={sock}",
        "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-crb,tpmdev=tpm0",
        "-drive", f"file=fat:rw:{esp},format=raw,if=none,id=esp",
        "-device", "virtio-blk-pci,drive=esp,bootindex=1",
        "-net", "none",
        "-serial", "mon:stdio", "-monitor", "none",
    ]
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT)
    text = bytearray()

    def reader():
        while True:
            b = p.stdout.read1(4096)
            if not b:
                break
            text.extend(b)

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    deadline = time.time() + seconds
    while time.time() < deadline and p.poll() is None:
        if done(text.decode(errors="replace")):
            time.sleep(1)
            break
        time.sleep(1)
    if p.poll() is None:
        p.kill()
    p.wait()
    t.join(5)
    tpm.terminate()
    tpm.wait()
    return text.decode(errors="replace").replace("\r", "")


def ukis(release_dir):
    """(name, signed UKI path, predicted PCR 11, init prefix) for each UKI."""
    rel = pathlib.Path(release_dir)
    try:
        doc = json.loads((rel / "release.json").read_text())
    except (OSError, ValueError) as e:
        raise InputError(f"{rel}/release.json: {e}") from e
    out = []
    seen = set()
    for img in doc.get("images", []):
        pcr11 = img.get("pcr11")
        # Discovery and wipe are one file, packed once: boot it once.
        if not pcr11 or img["digest"] in seen:
            continue
        seen.add(img["digest"])
        data = rel / "images" / img["digest"] / "data"
        if not data.is_file():
            raise InputError(f"{img['name']}: no {data}")
        out.append((img["name"], data, pcr11, INITS.get(img.get("kind"), INIT)))
    if not out:
        raise InputError(f"{rel}/release.json lists no UKI")
    return out


def check_one(d, name, uki, pcr11, db_vars, other_vars, seconds, log, init=INIT):
    esp = disk(d, uki)
    want_pcr = f"{init}PCR 11 sha256 {pcr11}"

    console = boot(d, esp, db_vars, seconds, lambda s: want_pcr in s or "PCR 11 sha256" in s
                   or "Kernel panic" in s)
    (log / f"{name}-db.log").write_text(console)
    for want, why in (
        ("Secure boot enabled", "did not boot under Secure Boot"),
        ("Kernel is locked down", "the kernel is not locked down"),
        (want_pcr, f"the init did not print the predicted PCR 11 {pcr11}"),
    ):
        if want not in console:
            raise CheckError(f"{name}: {why} (console in {log}/{name}-db.log)")

    console = boot(d, esp, other_vars, min(seconds, 120),
                   lambda s: "Linux version" in s or "Access Denied" in s)
    (log / f"{name}-other-db.log").write_text(console)
    if "Linux version" in console or init in console:
        raise CheckError(f"{name}: booted with another db certificate enrolled "
                         f"(console in {log}/{name}-other-db.log)")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("release_dir", help="sign_release.py's --out")
    ap.add_argument("--db-cert", required=True, help="the fleet's db certificate (PEM)")
    ap.add_argument("--log", required=True, help="write each boot's console here")
    ap.add_argument("--timeout", type=int, default=300, help="seconds per boot")
    a = ap.parse_args(argv)
    for tool in ("qemu-system-x86_64", "swtpm", "virt-fw-vars", "openssl"):
        if not shutil.which(tool):
            print(f"boot-check: {tool} not found", file=sys.stderr)
            return 2
    for f in (OVMF_CODE, OVMF_VARS, a.db_cert):
        if not os.path.exists(f):
            print(f"boot-check: {f} not found", file=sys.stderr)
            return 2
    try:
        images = ukis(a.release_dir)
    except InputError as e:
        print(f"boot-check: {e}", file=sys.stderr)
        return 2
    log = pathlib.Path(a.log)
    log.mkdir(parents=True, exist_ok=True)
    d = pathlib.Path(tempfile.mkdtemp(prefix="boot-check-"))
    try:
        other_key, other = d / "other-db.key", d / "other-db.pem"
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=boot-check another db", "-keyout", str(other_key),
             "-out", str(other)])
        db_vars = ovmf_vars(d, "fleet", a.db_cert)
        other_vars = ovmf_vars(d, "other", other)
        for name, uki, pcr11, init in images:
            check_one(d, name, uki, pcr11, db_vars, other_vars, a.timeout, log, init)
            print(f"boot-check: {name}: boots under the fleet's db with PCR 11 {pcr11}, "
                  "refused under another")
    except CheckError as e:
        print(f"boot-check: {e}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as e:
        print(f"boot-check: {' '.join(e.cmd)} failed: {e.stderr.decode(errors='replace')}",
              file=sys.stderr)
        return 2
    finally:
        shutil.rmtree(d, ignore_errors=True)
    print(f"boot-check: {len(images)} images pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
