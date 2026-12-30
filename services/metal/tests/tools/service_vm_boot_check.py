#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Boots the S3 service VM image and enrolls it against a real metal node
(metal-host-lifecycle tasks 7c-2 and 7c-3).

    service_vm_boot_check.py --node METAL_NODE --cli KYTHIRA_METAL
        --init KYTHIRA_METAL_IMAGE --uki-build UKI_BUILD_SH
        --kernel-src LINUX_TREE --service NODE_BINARY --provider TPM_SO
        [--mkfs MKE2FS] [--build-dir DIR]

The harness plays hull (antikythera hull-host-agent task 12) and the
storage vm_host the VM runs on, with one software TPM for both as hull's
TPM proxy gives them:

1. The image is built (uki/build.sh --image service_vm): the init, the
   node binary and the TPM key provider in the service-vm kernel's
   vmlinux, marked as an s3_storage service VM, with the boot node's
   URL and (QEMU's user network having no vsock) a TCP heartbeat
   listener of the harness's on its built-in command line.
2. The host's boot, as hull's would leave the TPM: firmware PCRs 0, 2
   and 7, the hull UKI in PCR 11, and PCR 13 extended with the image's
   SHA-256 as systemd-stub measures a slot's extra files. pcr13.py's
   prediction must equal what the TPM then holds, and is published on
   the vm_host image (`PutImage` `Pcr13`).
3. One `metal_node` runs every layer. The harness registers the host as
   a storage `vm_host` with an S3 service VM in its layout, provisions
   it (confirming its manual power tasks and sending the discovery
   report its netboot would), fetches its provisioning file
   from the boot surface as hull's helm would, builds the AKPV v3 frame
   helm would give hull for this boot (the host as its server, its
   service-vm lines as the layout) and extends PCR 15 with it as
   hull-init does. The host's helm keeps its keys in the host's TPM
   (`KeyCustody` tpm), so the init enrolls the host (`--enroll-only
   --measured` over swtpm's TCP port, PCR 15 left as it is) quoting PCRs
   0-7, 11, 13 and 15, and the host record keeps the PCR 15 it attested
   (task 16). The host is then `checking`.
4. The TPM's volatile state is stored and handed to QEMU, which
   boots the image through its PVH entry with hull's hand-off as its
   initrd: that frame at /kythira/host-provisioning, which the VM sends
   with its enrollment for metal to check against the PCR 15 its host
   attested and the layout the record says it runs. Also an NVMe
   drive and a user network. The init finds its marker, prints PCRs 11,
   13 and 15 without extending any, enrolls as the host's S3 service VM
   (`CN=kythira-metal-host-<id>-service-s3_storage`), formats and
   mounts the blank drive, starts the node, and beats: the listener
   must take a byte about every 5 s.
5. The node answers TLS on its forwarded port with the VM's certificate
   (its handshake signed in the TPM through the key provider): issued
   by the host CA, naming only `urn:kythira:metal:host:<id>:service:
   s3_storage`. The host record shows the VM's serial beside the host's
   own, which is unchanged.

The node binary is any that serves TLS from `KYTHIRA_NODE_TLS_*`; the
Metal Module job passes the khold_node its build makes (the S3 storage
node is not built there), with a controller key no layout is signed by.

Exits 77 (skipped) when a tool is missing.
"""

import argparse
import hashlib
import json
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
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lifecycle_boot_check as lc  # noqa: E402  (the PKI, the node and its API)

MAC = "52:54:00:4b:59:7c"
SERIAL = "KYTHIRA-SERVICE-VM-1"
DRIVE_SERIAL = "SVM-DRIVE-1"
HOST_IP = lc.HOST_IP


def akpv_frame(server_id, boot_epoch, layout):
    """antikythera's proto::encode_provisioning, version 3: what hull-init
    measures into the host's PCR 15 and hull hands each service VM."""
    body = layout.encode()
    return (b"AKPV" + struct.pack("<HBBQQQIHBB", 3, 1, 0, server_id, boot_epoch, 1, 0,
                                  len(body), 0, 0) + body)


class Heartbeats:
    """hull's end of the VM's heartbeat, over TCP: counts the bytes."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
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


def say(text):
    print(f"service_vm_boot_check: {text}", flush=True)


def skip(why):
    print(f"service_vm_boot_check: skipped: {why}")
    sys.exit(77)


class Tpm:
    """swtpm: first on a TCP port, the host's half; then handed to QEMU."""

    def __init__(self, d):
        self.state = os.path.join(d, "tpm")
        os.makedirs(self.state)
        self.port = lc.free_port()
        self.ctrl = self.port + 1
        self.p = None
        self.tcti = f"swtpm:host=127.0.0.1,port={self.port}"

    def start_tcp(self):
        self.p = subprocess.Popen(
            ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={self.state}",
             "--server", f"type=tcp,port={self.port},bindaddr=127.0.0.1",
             "--ctrl", f"type=tcp,port={self.ctrl},bindaddr=127.0.0.1",
             "--flags", "not-need-init,startup-clear"])
        end = time.time() + 10
        while time.time() < end:
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("swtpm did not listen")

    def tool(self, *args):
        return lc.run(list(args), env=dict(os.environ, TPM2TOOLS_TCTI=self.tcti)).stdout

    def extend(self, pcr, digest_hex):
        self.tool("tpm2_pcrextend", f"{pcr}:sha256={digest_hex}")

    def read(self, pcr):
        out = self.tool("tpm2_pcrread", f"sha256:{pcr}")
        for line in out.splitlines():
            line = line.strip()
            if line.startswith(f"{pcr}:"):
                return line.split("0x", 1)[1].strip().lower()
        raise RuntimeError(f"no PCR {pcr} in {out}")

    def ek_hash(self, d):
        pub = os.path.join(d, "ek.pub")
        self.tool("tpm2_createek", "-c", os.path.join(d, "ek.ctx"), "-G", "ecc", "-u", pub)
        self.tool("tpm2_flushcontext", "-t")
        with open(pub, "rb") as f:
            return hashlib.sha256(f.read()[2:]).hexdigest()  # TPMT_PUBLIC, as metal hashes it

    def save_and_stop(self):
        """The TPM's volatile state stored (its PCRs among it), then swtpm
        stopped. QEMU's TPM_Init on the next swtpm loads that state, so the
        VM meets a TPM already started with the host's PCRs, as it would
        behind hull's proxy to the host's own TPM. (A TPM2_Shutdown(STATE)
        does not survive QEMU: it initializes the TPM at realize and again
        at reset, and the second Startup(STATE) finds nothing saved, so
        SeaBIOS starts it clear. With the state loaded SeaBIOS's own
        Startup(CLEAR) is refused and it measures nothing; it then fails to
        disable the hierarchies, whose platform secret the host's firmware
        set.)"""
        lc.run(["swtpm_ioctl", "--tcp", f"127.0.0.1:{self.ctrl}", "-v"])
        lc.run(["swtpm_ioctl", "--tcp", f"127.0.0.1:{self.ctrl}", "-s"])
        self.p.wait(10)
        self.p = None

    def start_for_qemu(self):
        self.sock = os.path.join(self.state, "ctrl.sock")
        self.p = subprocess.Popen(
            ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={self.state}",
             "--ctrl", f"type=unixio,path={self.sock}"])
        end = time.time() + 10
        while time.time() < end and not os.path.exists(self.sock):
            time.sleep(0.1)
        if not os.path.exists(self.sock):
            raise RuntimeError("swtpm did not open its control socket")

    def close(self):
        if self.p is not None and self.p.poll() is None:
            self.p.kill()
            self.p.wait()


def fetch(url, ca):
    ctx = ssl.create_default_context(cafile=ca)
    with urllib.request.urlopen(url, context=ctx, timeout=10) as r:
        return r.read().decode()


def post(url, ca, body):
    ctx = ssl.create_default_context(cafile=ca)
    req = urllib.request.Request(url, data=body.encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
        return r.read().decode()


def check_vm_node(port, host_id, d, host_ca, host_ca_key):
    """The service VM's node over TLS: its certificate the VM's own.
    Returns why not, or None."""
    # A client of the hosts' own CA: the node checks peers against it.
    client_crt, client_key = lc.leaf(d, "node-client", host_ca, host_ca_key, "IP:127.0.0.1")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.load_verify_locations(host_ca)
    ctx.load_cert_chain(client_crt, client_key)
    end = time.time() + 120
    last = ""
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 5) as s:
                with ctx.wrap_socket(s) as t:
                    cert = t.getpeercert()
                    cn = dict(x[0] for x in cert["subject"]).get("commonName")
                    uris = [v for k, v in cert.get("subjectAltName", ()) if k == "URI"]
                    want_cn = f"kythira-metal-host-{host_id}-service-s3_storage"
                    want_uri = f"urn:kythira:metal:host:{host_id}:service:s3_storage"
                    if cn != want_cn or uris != [want_uri]:
                        return f"the VM's node answered as {cn} {uris}, not {want_cn} [{want_uri}]"
                    say(f"the VM's node answered {t.version()} as {cn}, {uris[0]}, "
                        "verified against the host CA")
                    return None
        except (OSError, ssl.SSLError) as e:
            last = str(e)
            time.sleep(2)
    return f"the VM's node did not answer TLS on its forwarded port: {last}"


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
    return text, f"the service VM's console never showed {missing}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", required=True)
    ap.add_argument("--cli", required=True)
    ap.add_argument("--init", required=True)
    ap.add_argument("--uki-build", required=True)
    ap.add_argument("--kernel-src", required=True)
    ap.add_argument("--service", required=True)
    ap.add_argument("--provider", required=True)
    ap.add_argument("--mkfs", default="/usr/sbin/mke2fs")
    ap.add_argument("--build-dir", default="",
                    help="where the image is built (kept, so a second run rebuilds less)")
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args()
    for tool in ("qemu-system-x86_64", "swtpm", "swtpm_ioctl", "tpm2_pcrextend", "tpm2_pcrread",
                 "tpm2_createek", "tpm2_flushcontext", "tpm2_changeauth", "openssl", "make"):
        if shutil.which(tool) is None:
            skip(f"{tool} not found")
    for f in (a.node, a.cli, a.init, a.service, a.provider, a.mkfs,
              os.path.join(a.kernel_src, "Makefile")):
        if not os.path.exists(f):
            skip(f"{f} not found")

    d = tempfile.mkdtemp(prefix="service-vm-check-")
    node = tpm = qemu = beats = None
    console = os.path.join(d, "console.log")
    try:
        ca, ca_key = lc.openssl_ca(d, "ca")
        node_crt, node_key = lc.leaf(d, "metal-1", ca, ca_key, f"IP:127.0.0.1,IP:{HOST_IP}")
        host_ca, host_ca_key = lc.openssl_ca(d, "hosts")

        # 1. The image, trusting this run's boot node CA.
        ed_key = os.path.join(d, "controller.key")
        lc.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", ed_key])
        der = subprocess.run(["openssl", "pkey", "-in", ed_key, "-pubout", "-outform", "DER"],
                             check=True, capture_output=True).stdout
        service_env = os.path.join(d, "service.env")
        with open(service_env, "w") as f:
            f.write("# the node in the service VM check's image\n"
                    f"KYTHIRA_KHOLD_CONTROLLER_KEYS=1:{der[-32:].hex()}\n"
                    "KYTHIRA_KHOLD_BIND=0.0.0.0\n"
                    "KYTHIRA_LOG_LEVEL=info\n")
        # The boot node's port is in the image (hull hands the VM no boot
        # node), so the ports come first.
        boot_port, api_port, raft_port, vm_port = (lc.free_port() for _ in range(4))
        beats = Heartbeats()
        build = a.build_dir or os.path.join(d, "image")
        say(f"building the service VM image in {build} (the kernel takes minutes)")
        lc.run([a.uki_build, "--image", "service_vm", "--init", a.init, "--ca", ca,
                "--service", a.service, "--provider", a.provider, "--mkfs", a.mkfs,
                "--service-env", service_env, "--kernel-src", a.kernel_src,
                "--boot-url", f"https://{HOST_IP}:{boot_port}",
                "--heartbeat", f"tcp:{HOST_IP}:{beats.port}", "--out", build])
        image = os.path.join(build, "service-vm.raw")
        pcr13_tool = os.path.join(os.path.dirname(os.path.abspath(a.uki_build)), "pcr13.py")
        predicted13 = lc.run([sys.executable, "-I", pcr13_tool, image]).stdout.strip()
        with open(image, "rb") as f:
            image_digest = hashlib.sha256(f.read()).hexdigest()

        # 2. The host's boot, as hull's leaves the TPM.
        tpm = Tpm(d)
        tpm.start_tcp()
        for pcr in (0, 2, 7):
            tpm.extend(pcr, hashlib.sha256(b"firmware").hexdigest())
        # Firmware leaves the platform hierarchy behind a secret of its own.
        # (QEMU's SeaBIOS, which cannot start the already-started TPM,
        # tries to disable the hierarchies with the empty one, and fails.)
        tpm.tool("tpm2_changeauth", "-c", "platform", os.urandom(16).hex())
        tpm.extend(11, hashlib.sha256(b"the hull UKI").hexdigest())
        tpm.extend(13, image_digest)  # systemd-stub: the slot's one extra file
        pcr11, pcr13 = tpm.read(11), tpm.read(13)
        if pcr13 != predicted13:
            return fail(f"pcr13.py predicts {predicted13}, the TPM holds {pcr13}")
        say(f"PCR 13 {pcr13}, as pcr13.py predicts")
        ek_hash = tpm.ek_hash(d)

        # 3. The node, the host's record and the host's own enrollment.
        keys_file = os.path.join(d, "keys")
        with open(keys_file, "w") as f:
            f.write(f"{lc.ACCESS_KEY} {lc.SECRET} 111122223333 service-vm admin\n")
        images = os.path.join(d, "images")
        os.makedirs(images)
        env = {
            "PATH": os.environ.get("PATH", ""),
            "KYTHIRA_NODE_ID": "1",
            "KYTHIRA_NODE_PEERS": f"1=127.0.0.1:{raft_port}",
            "KYTHIRA_NODE_RAFT_BIND": "127.0.0.1",
            "KYTHIRA_NODE_RAFT_PORT": str(raft_port),
            "KYTHIRA_NODE_DATA_DIR": os.path.join(d, "data"),
            "KYTHIRA_NODE_TLS_CERT": node_crt,
            "KYTHIRA_NODE_TLS_KEY": node_key,
            "KYTHIRA_NODE_TLS_CA": ca,
            "KYTHIRA_LOG_LEVEL": "warning",
            "KYTHIRA_METAL_ROLES": "gateway,front_end,data,boot",
            "KYTHIRA_METAL_API_BIND": "127.0.0.1",
            "KYTHIRA_METAL_API_PORT": str(api_port),
            "KYTHIRA_METAL_STATIC_KEYS_FILE": keys_file,
            "KYTHIRA_METAL_WORKFLOW_INTERVAL_MS": "200",
            "KYTHIRA_METAL_BOOT_NODE_ID": "bn-1",
            "KYTHIRA_METAL_BOOT_BIND": "127.0.0.1",
            "KYTHIRA_METAL_BOOT_PORT": str(boot_port),
            "KYTHIRA_METAL_BOOT_REFRESH_MS": "200",
            "KYTHIRA_METAL_IMAGE_DIR": images,
            "KYTHIRA_METAL_HOST_CA": host_ca,
            "KYTHIRA_METAL_HOST_CA_KEY": host_ca_key,
            "KYTHIRA_METAL_HOST_CA_CHAIN": host_ca,
        }
        node = lc.Node(a.node, a.cli, env, d, api_port, ca)
        if not node.ready():
            return fail("the node did not answer", node=node)
        node.call("put-boot-node", {"BootNodeId": "bn-1",
                                    "CertificateFingerprint": lc.key_fingerprint(node_crt),
                                    "Address": f"{HOST_IP}:{boot_port}"})
        image_id = node.call("put-image", {
            "Name": "hull-1", "Role": "vm_host", "S3Bucket": "images", "S3Key": "hull-1.efi",
            "Digest": hashlib.sha256(b"the hull UKI").hexdigest(), "Pcr11": pcr11,
            "Pcr13": pcr13})["ImageId"]
        host_id = node.call("register-host", {
            "Class": "storage", "Role": "vm_host", "Kind": "antikythera",
            "Identity": {"Macs": [MAC], "Serial": SERIAL, "EkHash": ek_hash},
            "Power": {"Driver": "manual"}, "ImageId": image_id, "BootNode": "bn-1",
            # helm in KVM guests with the host's TPM (task 21): its quote
            # takes PCR 15 as hull-init measured the frame (task 16).
            "KeyCustody": "tpm",
            "Layout": {"ServiceVms": [{"Service": "s3_storage", "Drives": [DRIVE_SERIAL],
                                       "Cpus": "0-1", "MemoryMiB": 1024,
                                       "NetworkFunction": "port 0000:00:03.0"}]}})["HostId"]
        node.call("provision-host", {"HostId": host_id})
        end = time.time() + 120
        confirmed = set()
        reported = False
        while node.host(host_id)["State"] != "booting":
            if time.time() > end:
                return fail(f"the host never booted: {node.host(host_id)}", node=node)
            task = node.host(host_id).get("PowerTask")
            if task and task["Seq"] not in confirmed:
                say(f"operator: {task['Task']}")
                node.call("confirm-power-task", {"HostId": host_id, "Seq": task["Seq"]})
                confirmed.add(task["Seq"])
            if confirmed and not reported and node.host(host_id)["State"] == "registered":
                # The discovery image's report, as the host's netboot sends it.
                post(f"https://127.0.0.1:{boot_port}/v1/discovery", ca, json.dumps({
                    "mac": MAC, "macs": [MAC], "serial": SERIAL, "ek_hash": ek_hash,
                    "cpu": {"model": "QEMU", "cores": 2}, "memory_bytes": 4 << 30,
                    "drives": [{"serial": DRIVE_SERIAL, "model": "QEMU NVMe", "bytes": 64 << 20,
                                "boot": False, "rotational": False}],
                    "nics": [{"mac": MAC, "speed_mbps": 25000}]}))
                reported = True
            time.sleep(0.5)
        local_boot = f"https://127.0.0.1:{boot_port}"
        # The boot surface answers from its last snapshot, taken once per
        # pass (KYTHIRA_METAL_BOOT_REFRESH_MS, gated by the workflow
        # interval), so for up to a pass after the admin API reads booting
        # it still serves this MAC the discovery file. Fetch until the
        # snapshot catches up; a file that is still wrong after that fails.
        end = time.time() + 30
        while True:
            provisioning = fetch(f"{local_boot}/v1/provisioning?mac={MAC}", ca)
            if not provisioning.startswith("kythira-metal-discovery ") or time.time() > end:
                break
            time.sleep(0.2)
        if f"service-vm s3_storage cpus 0-1 mem 1024M drives {DRIVE_SERIAL}" not in provisioning:
            return fail(f"the host's provisioning file has no S3 service VM:\n{provisioning}",
                        node=node)
        prov_file = os.path.join(d, "provisioning")
        with open(prov_file, "w") as f:
            f.write(provisioning)
        # hull-init's measurement of the frame helm built for this boot,
        # with the host's service-vm lines as its layout.
        layout = "".join(line + "\n" for line in provisioning.splitlines()
                         if line.startswith("service-vm "))
        frame = akpv_frame(host_id, 1, layout)
        tpm.extend(15, hashlib.sha256(frame).hexdigest())
        r = subprocess.run([a.init, "--provisioning", prov_file, "--ca", ca,
                            "--tpm", f"tcp:127.0.0.1:{tpm.port}", "--state",
                            os.path.join(d, "host-state"), "--boot-url", local_boot,
                            "--enroll-only", "--measured", "--root",
                            os.path.join(d, "no-root")],
                           capture_output=True, text=True, timeout=300)
        say("the host's enrollment:\n" + r.stdout.strip())
        if r.returncode != 0:
            return fail(f"the host did not enroll: {r.stderr}", node=node)
        h = node.host(host_id)
        if h["State"] != "checking" or not h.get("CertificateSerial"):
            return fail(f"the host is not enrolled: {h}", node=node)
        if h.get("ProvisioningPcr") != tpm.read(15):
            return fail(f"the host record holds PCR 15 {h.get('ProvisioningPcr')}, the TPM "
                        f"{tpm.read(15)}", node=node)
        host_serial = h["CertificateSerial"]

        # 4. The VM, on the same TPM.
        tpm.save_and_stop()
        tpm.start_for_qemu()
        initrd_root = os.path.join(d, "initrd")
        os.makedirs(os.path.join(initrd_root, "kythira"))
        with open(os.path.join(initrd_root, "kythira", "host-provisioning"), "wb") as f:
            f.write(frame)
        initrd = os.path.join(d, "host-provisioning.cpio")
        mkcpio = os.path.join(os.path.dirname(os.path.abspath(a.uki_build)), "mkcpio.py")
        lc.run([sys.executable, "-I", mkcpio, "--root", initrd_root, "--out", initrd])
        drive = os.path.join(d, "drive.raw")
        with open(drive, "wb") as f:
            f.truncate(64 << 20)
        accel = ["-accel", "kvm", "-accel", "tcg"] if os.access("/dev/kvm", os.W_OK) else \
            ["-accel", "tcg"]
        qemu_log = open(os.path.join(d, "qemu.log"), "wb")
        qemu = subprocess.Popen(
            ["qemu-system-x86_64", "-machine", "q35", *accel, "-cpu", "max", "-m", "1024",
             "-smp", "2", "-display", "none", "-no-reboot", "-monitor", "none",
             "-serial", f"file:{console}", "-kernel", image, "-initrd", initrd,
             "-chardev", f"socket,id=chrtpm,path={tpm.sock}",
             "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-crb,tpmdev=tpm0",
             "-drive", f"file={drive},if=none,id=drive0,format=raw",
             "-device", f"nvme,drive=drive0,serial={DRIVE_SERIAL}",
             "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{vm_port}-:7460",
             "-device", "virtio-net-pci,netdev=net0"],
            stdout=qemu_log, stderr=subprocess.STDOUT)
        text, why = wait_for(console, [
            f"kythira-metal-image: PCR 13 sha256 {pcr13}",
            f"kythira-metal-image: service VM s3_storage of host {host_id}",
            f"kythira-metal-image: enrolled as kythira-metal-host-{host_id}-service-s3_storage",
            "formatted and mounted at /var/lib/kythira/drive0",
            "kythira-metal-image: starting /usr/libexec/kythira/service",
            f"kythira-metal-image: heartbeat to tcp:{HOST_IP}:{beats.port} every 5000 ms",
        ], a.timeout, qemu)
        if why:
            with open(os.path.join(d, "qemu.log"), errors="replace") as f:
                return fail(why, node=node, console=text + f.read())
        if "extended into PCR 15" in text:
            return fail("the service VM extended PCR 15", node=node, console=text)

        # The beats: one about every 5 s while the node runs.
        end = time.time() + 60
        while len(beats.times) < 3 and time.time() < end and qemu.poll() is None:
            time.sleep(0.5)
        if len(beats.times) < 3:
            return fail(f"hull took {len(beats.times)} heartbeats in 60 s", node=node,
                        console=open(console, errors="replace").read())
        gaps = [b - a for a, b in zip(beats.times, beats.times[1:])]
        if any(g < 3 or g > 9 for g in gaps[-2:]):
            return fail(f"heartbeats {gaps} s apart, not every 5 s", node=node)
        say(f"hull took {len(beats.times)} heartbeats, {gaps[-1]:.1f} s apart")

        # 5. The VM's node, and the record.
        why = check_vm_node(vm_port, host_id, d, host_ca, host_ca_key)
        if why:
            return fail(why, node=node, console=text)
        h = node.host(host_id)
        creds = h.get("ServiceVmCertificates", [])
        if (h.get("CertificateSerial") != host_serial or len(creds) != 1
                or creds[0].get("Service") != "s3_storage" or not creds[0].get("CertificateSerial")):
            return fail(f"the host record does not hold the VM's certificate apart: {h}", node=node)
        say(f"host {host_id} keeps its certificate {host_serial}; its S3 service VM holds "
            f"{creds[0]['CertificateSerial']}")
        print("service_vm_boot_check: the S3 service VM image booted on its host's TPM, enrolled "
              "after the host and served TLS with its own certificate")
        return 0
    except (RuntimeError, subprocess.CalledProcessError) as e:
        detail = getattr(e, "stderr", "") or ""
        return fail(f"{e} {detail}", node=node,
                    console=open(console, errors="replace").read() if os.path.exists(console)
                    else "")
    finally:
        if qemu is not None and qemu.poll() is None:
            qemu.kill()
            qemu.wait()
        if tpm is not None:
            tpm.close()
        if beats is not None:
            beats.close()
        if node is not None:
            node.close()
        if not os.environ.get("KEEP"):
            shutil.rmtree(d, ignore_errors=True)
        else:
            print(f"kept {d}")


def fail(why, node=None, console=""):
    print(f"service_vm_boot_check: FAILED: {why}")
    if console:
        print("---- the service VM's console ----")
        print(console[-6000:])
    if node is not None:
        print("---- the node's log ----")
        print(node.node_log()[-4000:])
    return 1


if __name__ == "__main__":
    sys.exit(main())
