#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Boots the khold service VM image and checks its node runs under
ak-khold (khold-block-service task 32; metal-host-lifecycle Requirement
17; antikythera hull-host-agent task 12e-2).

    khold_vm_boot_check.py --init KYTHIRA_METAL_IMAGE --uki-build UKI_BUILD_SH
        --kernel-src LINUX_TREE --service KHOLD_NODE --ak-khold AK_KHOLD
        [--mkfs MKE2FS] [--build-dir DIR] [--no-vsock]

The harness plays hull and the helm guest's enrollment:

1. The image is built (uki/build.sh --image service_vm --service-vm
   khold): the init, khold_node and antikythera's ak-khold in the
   service-vm kernel's vmlinux, trusting this run's storage CA, with a
   service.env naming a controller key and the helm slot's bus addresses.
2. QEMU boots it through its PVH entry with hull's hand-off as its
   initrd: antikythera's binary AKPV v3 frame at
   /kythira/host-provisioning, the host's server id 42 and a khold
   service-vm line as its layout. Also an NVMe drive, a user network
   and a vhost-vsock device, as Cloud Hypervisor gives hull's VMs.
3. helm's enrollment is not played over the sideband (harbor's case,
   hull task 12f, does that against a real helm). Instead the same
   initrd carries the key and certificate ak-khold would have kept
   after it: a P-256 key and a leaf of the storage CA naming
   urn:antikythera:server:42 and the VM's address, where ak-khold's
   --key and --cert point. ak-khold checks them as it checks what helm
   brings (role_identity.hpp), so a wrong path, server or address shows
   as "no certificate yet".
4. The console must show the init take the host from the frame, format
   and mount the drive, and start ak-khold, and ak-khold listen on its
   sideband with its certificate in place. Then:
   - hull's end: the harness, listening on vsock port 2051, takes a
     beat about every 5 s, which ak-khold sends only while the node runs;
   - helm's end: a connection to the VM's port 2050 is accepted;
   - the node answers TLS on its forwarded hold port (7460) with the
     certificate ak-khold keeps, verified against the storage CA.

With --no-vsock (a machine without /dev/vhost-vsock, for a local run)
the sideband is a socket path inside the VM and the beats and the
sideband connection are not checked. Without it a missing
/dev/vhost-vsock is a skip.

Exits 77 (skipped) when a tool is missing.
"""

import argparse
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lifecycle_boot_check as lc  # noqa: E402  (the PKI helpers)

SERVER_ID = 42
DRIVE_SERIAL = "KHOLD-VM-DRIVE-1"
GUEST_IP = "10.0.2.15"  # QEMU's user network hands the VM this
GUEST_CID = 42
SIDEBAND_PORT = 2050    # antikythera proto::service_vm_sideband_port
HEARTBEAT_PORT = 2051   # antikythera proto::service_vm_heartbeat_port
STATE = "run/kythira/khold"  # image_khold_vm.hpp: the init's state dir + /khold


def say(text):
    print(f"khold_vm_boot_check: {text}", flush=True)


def skip(why):
    print(f"khold_vm_boot_check: skipped: {why}")
    sys.exit(77)


def fail(why, console=""):
    print(f"khold_vm_boot_check: FAILED: {why}")
    if console:
        print("---- the service VM's console ----")
        print(console[-8000:])
    return 1


def akpv_frame(server_id, boot_epoch, layout):
    """antikythera's proto::encode_provisioning, version 3, as hull hands
    it to each service VM."""
    body = layout.encode()
    return (b"AKPV" + struct.pack("<HBBQQQIHBB", 3, 1, 0, server_id, boot_epoch, 1, 0,
                                  len(body), 0, 0) + body)


class Heartbeats:
    """hull's heartbeat port on the host's vsock (CID 2 to the guest)."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        self.sock.bind((socket.VMADDR_CID_ANY, HEARTBEAT_PORT))
        self.sock.listen(4)
        self.times = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with c:
                while True:
                    b = c.recv(64)
                    if not b:
                        break
                    self.times.extend([time.time()] * len(b))

    def close(self):
        self.sock.close()


def wait_for(console_path, wants, seconds, qemu):
    end = time.time() + seconds
    text = ""
    while time.time() < end:
        if os.path.exists(console_path):
            with open(console_path, "rb") as f:
                text = f.read().decode(errors="replace")
        if all(w in text for w in wants):
            return text, None
        if qemu.poll() is not None:
            break
        time.sleep(1)
    missing = [w for w in wants if w not in text]
    if qemu.poll() is not None:
        return text, f"QEMU exited {qemu.returncode} before the console showed {missing}"
    return text, f"the khold VM's console never showed {missing}"


def check_node_tls(port, d, ca, ca_key):
    """The VM's node over TLS with the certificate ak-khold keeps. Returns
    why not, or None."""
    client_crt, client_key = lc.leaf(d, "khold-client", ca, ca_key, "IP:127.0.0.1")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.load_verify_locations(ca)
    ctx.load_cert_chain(client_crt, client_key)
    want = f"urn:antikythera:server:{SERVER_ID}"
    end = time.time() + 120
    last = ""
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 5) as s:
                with ctx.wrap_socket(s) as t:
                    cert = t.getpeercert()
                    uris = [v for k, v in cert.get("subjectAltName", ()) if k == "URI"]
                    ips = [v for k, v in cert.get("subjectAltName", ()) if k == "IP Address"]
                    if uris != [want] or GUEST_IP not in ips:
                        return f"the node answered as {uris} {ips}, not {want} at {GUEST_IP}"
                    say(f"the node answered {t.version()} as {uris[0]} at {GUEST_IP}, "
                        "verified against the storage CA")
                    return None
        except (OSError, ssl.SSLError) as e:
            last = str(e)
            time.sleep(2)
    return f"the node did not answer TLS on its forwarded hold port: {last}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--init", required=True)
    ap.add_argument("--uki-build", required=True)
    ap.add_argument("--kernel-src", required=True)
    ap.add_argument("--service", required=True, help="khold_node")
    ap.add_argument("--ak-khold", required=True)
    ap.add_argument("--mkfs", default="/usr/sbin/mke2fs")
    ap.add_argument("--build-dir", default="",
                    help="where the image is built (kept, so a second run rebuilds less)")
    ap.add_argument("--no-vsock", action="store_true",
                    help="no vhost-vsock here: a socket-path sideband, no beats checked")
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args()
    for tool in ("qemu-system-x86_64", "openssl", "make"):
        if shutil.which(tool) is None:
            skip(f"{tool} not found")
    for f in (a.init, a.service, a.ak_khold, a.mkfs, os.path.join(a.kernel_src, "Makefile")):
        if not os.path.exists(f):
            skip(f"{f} not found")
    vsock = not a.no_vsock
    if vsock and not os.access("/dev/vhost-vsock", os.R_OK | os.W_OK):
        skip("/dev/vhost-vsock is not usable (modprobe vhost_vsock), or pass --no-vsock")

    d = tempfile.mkdtemp(prefix="khold-vm-check-")
    qemu = beats = None
    console = os.path.join(d, "console.log")
    try:
        ca, ca_key = lc.openssl_ca(d, "storage")

        # 1. The image.
        ed_key = os.path.join(d, "controller.key")
        lc.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", ed_key])
        der = subprocess.run(["openssl", "pkey", "-in", ed_key, "-pubout", "-outform", "DER"],
                             check=True, capture_output=True).stdout
        service_env = os.path.join(d, "service.env")
        with open(service_env, "w") as f:
            f.write("# the khold VM check's image\n"
                    f"KYTHIRA_KHOLD_CONTROLLER_KEYS=1:{der[-32:].hex()}\n"
                    "KYTHIRA_KHOLD_VM_ADDR=20\n"
                    "KYTHIRA_KHOLD_VM_HELM_ADDR=8\n"
                    "KYTHIRA_KHOLD_VM_EID=30\n"
                    "KYTHIRA_KHOLD_VM_HELM_EID=10\n"
                    "KYTHIRA_KHOLD_VM_LINK_MBPS=25000\n"
                    "KYTHIRA_KHOLD_BIND=0.0.0.0\n"
                    "KYTHIRA_LOG_LEVEL=info\n")
            if not vsock:
                f.write("KYTHIRA_KHOLD_VM_SIDEBAND=/run/khold-sideband.sock\n")
        build = a.build_dir or os.path.join(d, "image")
        say(f"building the khold service VM image in {build} (the kernel takes minutes)")
        lc.run([a.uki_build, "--image", "service_vm", "--service-vm", "khold", "--init", a.init,
                "--ca", ca, "--service", a.service, "--ak-khold", a.ak_khold, "--mkfs", a.mkfs,
                "--service-env", service_env, "--kernel-src", a.kernel_src, "--out", build])
        image = os.path.join(build, "service-vm.raw")

        # 2-3. hull's hand-off, and what helm's enrollment would have left.
        initrd_root = os.path.join(d, "initrd")
        os.makedirs(os.path.join(initrd_root, "kythira"))
        layout = (f"service-vm khold cpus 0-1 mem 1024M drives {DRIVE_SERIAL} "
                  "net port 0000:00:03.0\n")
        with open(os.path.join(initrd_root, "kythira", "host-provisioning"), "wb") as f:
            f.write(akpv_frame(SERVER_ID, 1, layout))
        state = os.path.join(initrd_root, STATE)
        os.makedirs(state)
        crt, key = lc.leaf(d, "khold-vm", ca, ca_key,
                           f"URI:urn:antikythera:server:{SERVER_ID},IP:{GUEST_IP}")
        shutil.copy(key, os.path.join(state, "node.key"))
        os.chmod(os.path.join(state, "node.key"), 0o600)
        shutil.copy(crt, os.path.join(state, "node.pem"))
        os.chmod(os.path.join(state, "node.pem"), 0o644)
        initrd = os.path.join(d, "host-provisioning.cpio")
        mkcpio = os.path.join(os.path.dirname(os.path.abspath(a.uki_build)), "mkcpio.py")
        lc.run([sys.executable, "-I", mkcpio, "--root", initrd_root, "--out", initrd])

        # 4. The VM.
        drive = os.path.join(d, "drive.raw")
        with open(drive, "wb") as f:
            f.truncate(64 << 20)
        if vsock:
            beats = Heartbeats()
        hold_port = lc.free_port()
        accel = ["-accel", "kvm", "-accel", "tcg"] if os.access("/dev/kvm", os.W_OK) else \
            ["-accel", "tcg"]
        vsock_dev = ["-device", f"vhost-vsock-pci,guest-cid={GUEST_CID}"] if vsock else []
        qemu_log = open(os.path.join(d, "qemu.log"), "wb")
        qemu = subprocess.Popen(
            ["qemu-system-x86_64", "-machine", "q35", *accel, "-cpu", "max", "-m", "1024",
             "-smp", "2", "-display", "none", "-no-reboot", "-monitor", "none",
             "-serial", f"file:{console}", "-kernel", image, "-initrd", initrd,
             "-drive", f"file={drive},if=none,id=drive0,format=raw",
             "-device", f"nvme,drive=drive0,serial={DRIVE_SERIAL}",
             "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{hold_port}-:7460",
             "-device", "virtio-net-pci,netdev=net0", *vsock_dev],
            stdout=qemu_log, stderr=subprocess.STDOUT)
        sideband = f"vsock:{SIDEBAND_PORT}" if vsock else "/run/khold-sideband.sock"
        text, why = wait_for(console, [
            f"kythira-metal-image: service VM khold of host {SERVER_ID}",
            "formatted and mounted at /var/lib/kythira/drive0",
            f"kythira-metal-image: storage address {GUEST_IP}, 1 drives",
            "kythira-metal-image: starting /usr/libexec/kythira/ak-khold",
            f"ak-khold: server {SERVER_ID} sideband {sideband}",
        ], a.timeout, qemu)
        if why:
            with open(os.path.join(d, "qemu.log"), errors="replace") as f:
                return fail(why, console=text + f.read())
        if "no certificate yet" in text:
            return fail("ak-khold refused the certificate it keeps", console=text)
        if "PCR 15" in text and "extended" in text:
            return fail("the khold VM extended a PCR", console=text)

        why = check_node_tls(hold_port, d, ca, ca_key)
        if why:
            return fail(why, console=open(console, errors="replace").read())

        if vsock:
            end = time.time() + 60
            while len(beats.times) < 3 and time.time() < end and qemu.poll() is None:
                time.sleep(0.5)
            if len(beats.times) < 3:
                return fail(f"hull took {len(beats.times)} heartbeats in 60 s",
                            console=open(console, errors="replace").read())
            gaps = [b - a for a, b in zip(beats.times, beats.times[1:])]
            if any(g < 3 or g > 9 for g in gaps[-2:]):
                return fail(f"heartbeats {gaps} s apart, not every 5 s")
            say(f"hull took {len(beats.times)} heartbeats, {gaps[-1]:.1f} s apart")
            with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as s:
                s.settimeout(10)
                try:
                    s.connect((GUEST_CID, SIDEBAND_PORT))
                except OSError as e:
                    return fail(f"the VM's sideband port {SIDEBAND_PORT} refused helm: {e}",
                                console=open(console, errors="replace").read())
            say(f"the VM's ak-khold accepted a connection on vsock port {SIDEBAND_PORT}")
        else:
            say("--no-vsock: beats and the vsock sideband not checked")
        print("khold_vm_boot_check: the khold service VM image booted from hull's frame, "
              "readied its drive and ran khold_node under ak-khold with its certificate")
        return 0
    except (RuntimeError, subprocess.CalledProcessError) as e:
        detail = getattr(e, "stderr", "") or ""
        return fail(f"{e} {detail}",
                    console=open(console, errors="replace").read() if os.path.exists(console)
                    else "")
    finally:
        if qemu is not None and qemu.poll() is None:
            qemu.kill()
            qemu.wait()
        if beats is not None:
            beats.close()


if __name__ == "__main__":
    sys.exit(main())
