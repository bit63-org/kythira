#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Takes one QEMU machine from discovery to retirement against a real
metal node (metal-host-lifecycle task 15a-2).

    lifecycle_boot_check.py --node METAL_NODE --cli KYTHIRA_METAL
        --kernel BZIMAGE --init KYTHIRA_METAL_IMAGE
        --uki-build UKI_BUILD_SH --ipxe-build IPXE_BUILD_SH [--ipxe-src DIR]
        [--service KHOLD_NODE --provider KYTHIRA_METAL_TPM_SO [--mkfs MKE2FS]]

One `metal_node` runs every layer (gateway, front end, data, boot) with
TLS, a host CA and a workflow pass every 200 ms. Its boot surface listens
where QEMU's user network reaches the host (10.0.2.2), its iPXE binary is
built for that address, and one signed UKI is its discovery image, the
khold role image and (by default) its wipe image: the init picks what to
do from the provisioning file. The khold service is played by a small
mutual-TLS server that answers every join, refresh and drain `done`.
The machine is a Secure Boot OVMF VM with a software TPM, an SMBIOS
serial, an NVMe drive and a virtio NIC that reports 25 Gb/s; the harness
is its operator, powering it as a `manual` host's tasks ask and then
confirming each task.

1. An unknown machine boots the discovery image and is listed as
   unclaimed, with its MAC, serial and endorsement key hash.
2. The operator registers it from that report and provisions it: it
   boots its role image, enrolls with the TPM (the data layer checks
   PCR 11 against the image's and pins the firmware PCRs), posts its
   signed self-checks, joins khold and is `in_service`.
3. The operator deprovisions it: khold drains it, its certificate is
   revoked, it boots the wipe image, which sanitizes the drives it can,
   clears the TPM and reports, and the host is `retired` with its wipe
   report. QEMU's NVMe has no Sanitize, so that drive is listed for
   destruction, as it would be on real hardware without the command.

With `--service` (task 7b-2b) the khold role image is the Kythira host
image instead: a second UKI that runs that `khold_node` with the TPM key
provider. Once the host is in service the harness also checks that the
image formatted and mounted the blank NVMe drive and started the node,
and that the node answers TLS on its hold port (forwarded by QEMU) with
the certificate the data layer issued to this host, chained to the host
CA, its handshake signed in the TPM.

With `--service` the check also takes the host through a zone outage
(az-cold-start task 4): the image promoted itself to the drive's boot
cache, the node and the machine lose power, the machine powers on from
the drive (the firmware's order, as an unplanned power-on would) and
serves with its last certificate after 30 s without a boot node, and
once the node is back the next boot from the drive enrolls again.

Exits 77 (skipped) when a tool is missing.
"""

import argparse
import hashlib
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

MAC = "52:54:00:4b:59:15"
SERIAL = "KYTHIRA-LIFECYCLE-1"
OVMF_CODE = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"
OVMF_VARS = "/usr/share/OVMF/OVMF_VARS_4M.fd"
HOST_IP = "10.0.2.2"
OWNER = "6b796b61-0000-4000-8000-00000000000b"
ACCESS_KEY = "METALLIFECYCLEKEY"
SECRET = "metal-lifecycle-secret"


def skip(why):
    print(f"lifecycle_boot_check: skipped: {why}")
    sys.exit(77)


def say(text):
    print(f"lifecycle_boot_check: {text}", flush=True)


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


_HANDED_OUT = set()


def free_port():
    """A free loopback port no earlier call returned: each pick closes its
    socket, so the kernel may hand the same port to the next bind(0)."""
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port not in _HANDED_OUT:
            _HANDED_OUT.add(port)
            return port


# ---- PKI -------------------------------------------------------------------------


def openssl_ca(d, name):
    key, crt = os.path.join(d, f"{name}.key"), os.path.join(d, f"{name}.pem")
    run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", key, "-out", crt, "-days", "2",
         "-subj", f"/CN=kythira-metal-lifecycle {name}",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
    return crt, key


def leaf(d, name, ca, ca_key, sans):
    key, csr, crt = (os.path.join(d, f"{name}.{x}") for x in ("key", "csr", "pem"))
    ext = os.path.join(d, f"{name}.cnf")
    run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", key, "-out", csr, "-subj", f"/CN={name}"])
    with open(ext, "w") as f:
        f.write(f"subjectAltName={sans}\nextendedKeyUsage=serverAuth,clientAuth\n")
    run(["openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
         "-CAcreateserial", "-out", crt, "-days", "1", "-extfile", ext])
    return crt, key


def key_fingerprint(cert):
    der = run(["sh", "-c", f"openssl x509 -in {cert} -pubkey -noout | "
               "openssl pkey -pubin -outform DER | openssl dgst -sha256 -hex"]).stdout
    return der.strip().split()[-1]


def secure_boot_key(d, name):
    key, crt = os.path.join(d, f"{name}.key"), os.path.join(d, f"{name}.crt")
    run(["openssl", "req", "-quiet", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-new",
         "-x509", "-sha256", "-days", "1", "-subj", f"/CN=kythira-metal-lifecycle {name}/",
         "-out", crt])
    return key, crt


# ---- the khold service's side of the link ---------------------------------------------


class KholdLink:
    """The khold service's metal link: every call answered done. (Task 15b
    serves EC2's link from it too; `requests` keeps every call whole.)"""

    def __init__(self, cert, key, ca):
        self.calls = []
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                req = json.loads(body)
                outer.calls.append((req["Call"], req["Host"].get("State", "")))
                outer.requests.append(req)
                out = json.dumps({"Status": "done", "Detail": "", "Degraded": []}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        ctx.load_verify_locations(ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


# ---- the machine ----------------------------------------------------------------------


class Machine:
    """One VM whose TPM state, firmware variables and drives outlive its
    boots, powered as an operator would."""

    def __init__(self, d, ipxe_dir, vars_fd, forwards=(), mac=MAC, serial=SERIAL, tap="",
                 drive=True, iommu=False, drive_size="32M"):
        """`tap` puts the NIC on that tap device instead of QEMU's user
        network (whose TFTP serves `ipxe_dir`); `drive` gives it an NVMe
        drive of `drive_size` (sparse); `iommu` an Intel IOMMU (task
        15b)."""
        self.d = d
        self.ipxe_dir = ipxe_dir
        # (host port, guest port) pairs QEMU's user network forwards.
        self.forwards = list(forwards)
        self.mac, self.serial, self.tap = mac, serial, tap
        self.drive, self.iommu = drive, iommu
        os.makedirs(d, exist_ok=True)
        self.vars = os.path.join(d, "vars-machine.fd")
        shutil.copyfile(vars_fd, self.vars)
        self.tpm_dir = os.path.join(d, "tpm")
        os.makedirs(self.tpm_dir)
        if drive:
            run(["truncate", "-s", drive_size, os.path.join(d, "nvme.img")])
        self.qemu = None
        self.tpm = None
        self.text = bytearray()
        self.boots = 0
        self.last_serial = None

    def running(self):
        return self.qemu is not None and self.qemu.poll() is None

    def console(self):
        return self.text.decode(errors="replace").replace("\r", "")

    def power_off(self):
        if self.qemu is not None:
            if self.qemu.poll() is None:
                self.qemu.kill()
            self.qemu.wait()
            self.qemu = None
        if self.tpm is not None:
            self.tpm.terminate()
            self.tpm.wait()
            self.tpm = None

    def power_on(self, local=False):
        """Powers the machine on (or cycles it) to network boot: every
        boot the metal workflow plans is a one-time network boot. With
        `local`, the firmware's own order instead, the drive before the
        network: what an unplanned power-on (an outage) boots
        (az-cold-start task 4)."""
        self.power_off()
        self.boots += 1
        self.text.extend(f"\n==== boot {self.boots} ====\n".encode())
        sock = os.path.join(self.d, "swtpm.sock")
        if os.path.exists(sock):
            os.remove(sock)
        self.tpm = subprocess.Popen(
            ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={self.tpm_dir}",
             "--ctrl", f"type=unixio,path={sock}", "--terminate"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            if os.path.exists(sock):
                break
            time.sleep(0.1)
        accel = (["-accel", "kvm"] if os.access("/dev/kvm", os.R_OK | os.W_OK)
                 else ["-accel", "tcg"])
        if self.tap:
            netdev = f"tap,id=n0,ifname={self.tap},script=no,downscript=no"
        else:
            netdev = (f"user,id=n0,tftp={self.ipxe_dir},bootfile=snponly.efi"
                      + "".join(f",hostfwd=tcp:127.0.0.1:{h}-:{g}" for h, g in self.forwards))
        machine = "q35,smm=on" + (",kernel-irqchip=split" if self.iommu else "")
        cmd = [
            "qemu-system-x86_64", *accel, "-machine", machine, "-cpu", "max",
            "-m", "1024", "-smp", "2", "-nographic", "-no-reboot",
            "-global", "driver=cfi.pflash01,property=secure,value=on",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={OVMF_CODE}",
            "-drive", f"if=pflash,format=raw,unit=1,file={self.vars}",
            "-chardev", f"socket,id=chrtpm,path={sock}",
            "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-crb,tpmdev=tpm0",
            "-smbios", f"type=1,serial={self.serial}",
            *(["-device", "intel-iommu,intremap=on"] if self.iommu else []),
            "-netdev", netdev,
            "-device",
            f"virtio-net-pci,netdev=n0,mac={self.mac},romfile=,bootindex={2 if local else 1},"
            "speed=25000,duplex=full",
            *(["-drive", f"file={os.path.join(self.d, 'nvme.img')},format=raw,if=none,id=nvme",
               "-device",
               f"nvme,drive=nvme,serial=NVME-LIFE-1,bootindex={1 if local else 2}"]
              if self.drive else []),
            "-serial", "mon:stdio", "-monitor", "none",
        ]
        self.qemu = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT)
        p = self.qemu

        def reader():
            while True:
                b = p.stdout.read1(4096)
                if not b:
                    break
                self.text.extend(b)

        threading.Thread(target=reader, daemon=True).start()

    def wait_off(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            if not self.running():
                self.power_off()
                return True
            time.sleep(1)
        return False


# ---- the node and its API ----------------------------------------------------------------


class Node:
    def __init__(self, binary, cli, env, d, api_port, ca):
        self.cli = cli
        self.ca = ca
        self.endpoint = f"https://127.0.0.1:{api_port}"
        # Appended to: the outage check starts the node a second time.
        self.log = open(os.path.join(d, "node.log"), "ab")
        self.p = subprocess.Popen([binary], env=env, stdout=self.log, stderr=subprocess.STDOUT)
        self.d = d

    def call(self, op, body=None, ok=True):
        env = dict(os.environ, AWS_ACCESS_KEY_ID=ACCESS_KEY, AWS_SECRET_ACCESS_KEY=SECRET)
        r = subprocess.run([self.cli, "--endpoint", self.endpoint, "--ca", self.ca, op,
                            json.dumps(body or {})], env=env, capture_output=True, text=True)
        if r.returncode != 0:
            if ok:
                raise RuntimeError(f"{op} failed: {r.stdout}{r.stderr}")
            return None
        text = r.stdout
        at = text.rfind("\n{")
        return json.loads(text if at < 0 else text[at + 1:])

    def ready(self, seconds=60):
        end = time.time() + seconds
        while time.time() < end:
            if self.p.poll() is not None:
                return False
            if self.call("describe-hosts", {}, ok=False) is not None:
                return True
            time.sleep(0.5)
        return False

    def host(self, host_id):
        return self.call("describe-hosts", {"HostIds": [host_id]})["Hosts"][0]

    def node_log(self):
        self.log.flush()
        with open(os.path.join(self.d, "node.log"), "rb") as f:
            return f.read().decode(errors="replace")

    def close(self):
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        self.log.close()


def operate(node, machine, host_id, want, seconds):
    """Plays the operator for `host_id` until it is `want` with no goal:
    each power task is done (the machine powered on or cycled) and then
    confirmed. Returns the host and the tasks it was given."""
    end = time.time() + seconds
    done = set()
    tasks = []
    last = None
    while time.time() < end:
        h = node.host(host_id)
        state = (h["State"], h.get("Goal", ""))
        if state != last:
            say(f"host {host_id}: {h['State']} (goal {h.get('Goal', 'none')})")
            last = state
        if h["State"] == want and h.get("Goal", "none") in ("", "none"):
            return h, tasks
        if h["State"] in ("failed",) and want != "failed":
            raise RuntimeError(f"host {host_id} failed: {h.get('FailureReason', '')}")
        task = h.get("PowerTask")
        if task and task["Seq"] not in done:
            say(f"operator: {task['Task']}")
            tasks.append(task["Task"])
            machine.power_on()
            node.call("confirm-power-task", {"HostId": host_id, "Seq": task["Seq"]})
            done.add(task["Seq"])
        time.sleep(1)
    raise RuntimeError(f"host {host_id} did not reach {want}: last {last}")


def check_host_image_node(machine, host_id, port, d, host_ca, host_ca_key, since=0,
                          formatted=True, expect_serial=None):
    """The host image's half (task 7b-2b): its drive made ready, its node
    started, and the node's TLS answered with this host's certificate
    (with `expect_serial`, that very certificate). Only console output
    after `since` counts. Returns why not, or None."""
    end = time.time() + 180
    for want in ("formatted and mounted at /var/lib/kythira/drive0" if formatted
                 else "mounted at /var/lib/kythira/drive0",
                 "starting /usr/libexec/kythira/service"):
        while want not in machine.console()[since:] and time.time() < end:
            time.sleep(1)
        if want not in machine.console()[since:]:
            return f"the host image never said {want!r}"
    # A client of the hosts' own CA: the node checks peers against it.
    client_crt, client_key = leaf(d, "hold-client", host_ca, host_ca_key, "IP:127.0.0.1")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.load_verify_locations(host_ca)
    ctx.load_cert_chain(client_crt, client_key)
    last = ""
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with ctx.wrap_socket(raw) as tls:
                    cert = tls.getpeercert()
                    version = tls.version()
            subject = dict(x[0] for x in cert["subject"])
            want_cn = f"kythira-metal-host-{host_id}"
            if subject.get("commonName") != want_cn:
                return f"the node presented {subject}, not {want_cn}"
            sans = [v for k, v in cert.get("subjectAltName", ()) if k == "URI"]
            if f"urn:kythira:metal:host:{host_id}" not in sans:
                return f"the node's certificate names {sans}"
            if expect_serial is not None and cert.get("serialNumber") != expect_serial:
                return (f"the node presented certificate {cert.get('serialNumber')}, "
                        f"not {expect_serial}")
            machine.last_serial = cert.get("serialNumber")
            say(f"khold_node in the host image answered {version} as {want_cn}, "
                f"verified against the host CA ({sans})")
            return None
        except (OSError, ssl.SSLError) as e:
            last = str(e)
            time.sleep(2)
    return f"the host image's node never answered TLS on its hold port: {last}"


def wait_console(machine, want, since, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if want in machine.console()[since:]:
            return True
        time.sleep(1)
    return want in machine.console()[since:]


def check_outage(a, machine, node, env, d, api_port, ca, host_id, hold_port, host_ca,
                 host_ca_key):
    """az-cold-start task 4: the host made its netbooted image its
    last-known-good copy; the zone loses power (the node, which is every
    layer, and the machine); the machine comes back first, from its copy
    on the drive, finds no boot node in 30 s and serves with the
    certificate it last enrolled with, its keys unsealed from the TPM;
    then the node comes back, and the next power-on from the copy is
    answered, enrolls again and is in service. Returns the running node
    and why not, or None."""
    if "is this host's last-known-good" not in machine.console():
        return node, "the netbooted host image did not become its last-known-good copy"
    serial = machine.last_serial
    machine.power_off()
    node.close()
    say("outage: the node and the machine lost power; the machine comes back first")
    since = len(machine.console())
    machine.power_on(local=True)
    if not wait_console(machine, "boot cache: no boot node answered in 30 s", since, 300):
        return node, "the machine did not boot its copy and wait 30 s for a boot node"
    why = check_host_image_node(machine, host_id, hold_port, d, host_ca, host_ca_key,
                                since=since, formatted=False, expect_serial=serial)
    if why:
        return node, f"from the copy: {why}"
    say(f"from its last-known-good copy with the boot layer down, host {host_id} serves "
        f"with its last certificate ({serial})")
    machine.power_off()
    node = Node(a.node, a.cli, env, d, api_port, ca)
    if not node.ready():
        return node, "the node did not come back"
    since = len(machine.console())
    machine.power_on(local=True)
    if not wait_console(machine, "kythira-metal-image: enrolled: certificate until", since,
                        300):
        return node, "the copy did not enroll once its boot node was back"
    if "netbooting" in machine.console()[since:]:
        return node, "the copy netbooted though its boot node names it"
    why = check_host_image_node(machine, host_id, hold_port, d, host_ca, host_ca_key,
                                since=since, formatted=False)
    if why:
        return node, f"from the copy, answered: {why}"
    h = node.host(host_id)
    if h["State"] != "in_service":
        return node, f"the host is {h['State']} after its boot from the copy"
    say(f"with its boot node back, the copy enrolled again ({machine.last_serial}) and host "
        f"{host_id} is in service")
    return node, None


def fail(why, machine=None, node=None):
    print(f"FAIL: {why}")
    if machine is not None:
        print(machine.console()[-6000:])
    if node is not None:
        print("---- node log ----")
        print(node.node_log()[-4000:])
    return 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", required=True)
    ap.add_argument("--cli", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--init", required=True)
    ap.add_argument("--uki-build", required=True)
    ap.add_argument("--ipxe-build", required=True)
    ap.add_argument("--ipxe-src", default=os.environ.get("KYTHIRA_METAL_IPXE_SRC", ""))
    ap.add_argument("--service", default="",
                    help="a khold_node: the role image becomes the host image running it")
    ap.add_argument("--provider", default="", help="kythira-metal-tpm.so, with --service")
    ap.add_argument("--mkfs", default="/usr/sbin/mke2fs")
    ap.add_argument("--mkfat", default="/usr/sbin/mkfs.fat")
    ap.add_argument("--timeout", type=int, default=1800)
    a = ap.parse_args()
    if bool(a.service) != bool(a.provider):
        ap.error("--service and --provider go together")
    for tool in ("qemu-system-x86_64", "swtpm", "virt-fw-vars", "ukify", "sbsign",
                 "openssl", "make", "gcc", "git", "zstd"):
        if shutil.which(tool) is None:
            skip(f"{tool} not found")
    for f in (OVMF_CODE, OVMF_VARS, "/usr/lib/systemd/boot/efi/linuxx64.efi.stub"):
        if not os.path.exists(f):
            skip(f"{f} not found")
    for f in (a.kernel, a.init, a.node, a.cli, *([a.service, a.provider, a.mkfs, a.mkfat]
                                                   if a.service else [])):
        if not os.path.exists(f):
            skip(f"{f} not built")

    d = tempfile.mkdtemp(prefix="lifecycle-check-")
    node = machine = link = None
    try:
        ca, ca_key = openssl_ca(d, "ca")
        node_crt, node_key = leaf(d, "metal-1", ca, ca_key, f"IP:127.0.0.1,IP:{HOST_IP}")
        khold_crt, khold_key = leaf(d, "khold-link", ca, ca_key, "IP:127.0.0.1")
        host_ca, host_ca_key = openssl_ca(d, "hosts")
        keys = {n: secure_boot_key(d, n) for n in ("pk", "kek", "db")}
        vars_fd = os.path.join(d, "vars.fd")
        run(["virt-fw-vars", "--input", OVMF_VARS, "--output", vars_fd,
             "--set-pk", OWNER, keys["pk"][1], "--add-kek", OWNER, keys["kek"][1],
             "--add-db", OWNER, keys["db"][1], "--secure-boot"])

        boot_port, api_port, raft_port = free_port(), free_port(), free_port()
        url = f"https://{HOST_IP}:{boot_port}"
        uki_dir = os.path.join(d, "uki")
        run([a.uki_build, "--image", "discovery", "--init", a.init, "--kernel", a.kernel,
             "--ca", ca, "--key", keys["db"][0], "--cert", keys["db"][1], "--out", uki_dir])
        ipxe_dir = os.path.join(d, "ipxe")
        cmd = [a.ipxe_build, "--boot-url", url, "--ca", ca, "--out", ipxe_dir,
               "--sign-key", keys["db"][0], "--sign-cert", keys["db"][1]]
        if a.ipxe_src:
            cmd += ["--src", a.ipxe_src]
        run(cmd)
        images = os.path.join(d, "images")
        os.makedirs(images)

        def stage(out, name):
            with open(os.path.join(out, f"{name}.efi"), "rb") as f:
                image = f.read()
            digest = hashlib.sha256(image).hexdigest()
            with open(os.path.join(out, "pcr11")) as f:
                pcr11 = f.read().strip()
            with open(os.path.join(images, f"{digest}.efi"), "wb") as f:
                f.write(image)
            return digest, pcr11

        digest, pcr11 = stage(uki_dir, "discovery")
        role_digest, role_pcr11 = digest, pcr11
        hold_port = 0
        if a.service:
            # The host image: khold_node with a controller key no layout
            # will ever be signed by (the node starts and serves, and
            # takes no volume), listening on IPv4.
            ed_key = os.path.join(d, "controller.key")
            run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", ed_key])
            der = subprocess.run(["openssl", "pkey", "-in", ed_key, "-pubout", "-outform", "DER"],
                                 check=True, capture_output=True).stdout
            controller = der[-32:].hex()
            service_env = os.path.join(d, "service.env")
            with open(service_env, "w") as f:
                f.write("# khold_node in the lifecycle check's host image\n"
                        f"KYTHIRA_KHOLD_CONTROLLER_KEYS=1:{controller}\n"
                        "KYTHIRA_KHOLD_BIND=0.0.0.0\n"
                        "KYTHIRA_LOG_LEVEL=info\n")
            host_dir = os.path.join(d, "uki-host")
            run([a.uki_build, "--image", "host", "--init", a.init, "--kernel", a.kernel,
                 "--ca", ca, "--key", keys["db"][0], "--cert", keys["db"][1],
                 "--service", a.service, "--provider", a.provider, "--mkfs", a.mkfs,
                 "--mkfat", a.mkfat,
                 "--service-env", service_env, "--out", host_dir])
            role_digest, role_pcr11 = stage(host_dir, "host")
            hold_port = free_port()
        keys_file = os.path.join(d, "keys")
        with open(keys_file, "w") as f:
            f.write(f"{ACCESS_KEY} {SECRET} 111122223333 lifecycle admin\n")

        link = KholdLink(khold_crt, khold_key, ca)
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
            "KYTHIRA_METAL_IPXE_BINARY": os.path.join(ipxe_dir, "snponly.efi"),
            "KYTHIRA_METAL_DISCOVERY_IMAGE": digest,
            "KYTHIRA_METAL_HOST_CA": host_ca,
            "KYTHIRA_METAL_HOST_CA_KEY": host_ca_key,
            "KYTHIRA_METAL_HOST_CA_CHAIN": host_ca,
            "KYTHIRA_METAL_SERVICE_ENDPOINTS": f"khold=https://127.0.0.1:{link.port}",
        }
        node = Node(a.node, a.cli, env, d, api_port, ca)
        if not node.ready():
            return fail("the node did not answer", node=node)
        node.call("put-boot-node", {"BootNodeId": "bn-1",
                                    "CertificateFingerprint": key_fingerprint(node_crt),
                                    "Address": f"{HOST_IP}:{boot_port}"})
        node.call("put-image", {"Name": "khold-1", "Role": "khold", "S3Bucket": "images",
                                "S3Key": "khold-1.efi", "Digest": role_digest,
                                "Pcr11": role_pcr11})

        # 1. Unknown: the discovery image reports it.
        # The host image lays drive 0 out with its 1 GiB boot cache, so its
        # drive must hold that twice.
        machine = Machine(d, ipxe_dir, vars_fd, [(hold_port, 7460)] if hold_port else [],
                          drive_size="4G" if a.service else "32M")
        machine.power_on()
        if not machine.wait_off(a.timeout // 4):
            return fail("the discovery boot did not power off", machine, node)
        unclaimed = node.call("describe-unclaimed-hosts", {})["Reports"]
        if len(unclaimed) != 1 or unclaimed[0]["Mac"] != MAC:
            return fail(f"the machine is not listed as unclaimed: {unclaimed}", machine, node)
        u = unclaimed[0]
        if u["Serial"] != SERIAL or len(u.get("EkHash", "")) != 64:
            return fail(f"the unclaimed report is wrong: {u}", machine, node)
        say(f"discovered {MAC}, serial {u['Serial']}, EK {u['EkHash']}")

        # 2. Registered from the report and provisioned into service.
        host_id = node.call("register-host", {
            "Class": "storage", "Role": "khold",
            "Identity": {"Macs": u["Macs"], "Serial": u["Serial"], "EkHash": u["EkHash"]},
            "Power": {"Driver": "manual"}, "ImageId": 1, "BootNode": "bn-1"})["HostId"]
        node.call("provision-host", {"HostId": host_id})
        h, tasks = operate(node, machine, host_id, "in_service", a.timeout // 2)
        console = machine.console()
        for want, why in (
            ("kythira-metal-image: enrolled: certificate until",
             "the role image did not enroll"),
            ("kythira-metal-image: self-checks taken", "the self-checks were not taken"),
        ):
            if want not in console:
                return fail(why, machine, node)
        checks = h.get("Checks", {})
        if not checks or not any(dr.get("Healthy") for dr in checks.get("Drives", [])):
            return fail(f"the host's checks are not on its record: {h}", machine, node)
        if not checks.get("SecureBoot") or checks.get("Links", [{}])[0].get("Mbps") != 25000:
            return fail(f"the checks did not see Secure Boot or the 25 Gb/s link: {checks}",
                        machine, node)
        if not any(c == "join" for c, _ in link.calls):
            return fail(f"khold was never asked to join the host: {link.calls}", machine, node)
        say(f"host {host_id} in service after {len(tasks)} power tasks; checks {checks}")
        if a.service:
            why = check_host_image_node(machine, host_id, hold_port, d, host_ca, host_ca_key)
            if why:
                return fail(why, machine, node)
            node, why = check_outage(a, machine, node, env, d, api_port, ca, host_id, hold_port,
                                     host_ca, host_ca_key)
            if why:
                return fail(why, machine, node)
        else:
            machine.wait_off(120)

        # 3. Deprovisioned: drained, wiped, retired.
        node.call("deprovision-host", {"HostId": host_id})
        h, wipe_tasks = operate(node, machine, host_id, "retired", a.timeout // 2)
        machine.wait_off(120)
        console = machine.console()
        if not any("to wipe it" in t for t in wipe_tasks):
            return fail(f"no wipe task was given: {wipe_tasks}", machine, node)
        for want, why in (
            ("kythira-metal-image: TPM cleared", "the wipe image did not clear the TPM"),
            ("kythira-metal-image: wipe report accepted", "the wipe report was not accepted"),
        ):
            if want not in console:
                return fail(why, machine, node)
        if not any(c == "drain" for c, _ in link.calls):
            return fail(f"khold was never asked to drain the host: {link.calls}", machine, node)
        wipe = h.get("Wipe", {})
        if not wipe.get("TpmCleared"):
            return fail(f"the wipe report on the record has no TPM cleared: {h}", machine, node)
        say(f"host {host_id} retired; wipe {wipe}")
        print("lifecycle_boot_check: a machine was discovered, registered, provisioned, "
              "enrolled, checked, joined, drained, wiped and retired")
        return 0
    except RuntimeError as e:
        return fail(str(e), machine, node)
    finally:
        if machine is not None:
            machine.power_off()
        if node is not None:
            node.close()
        if link is not None:
            link.close()
        if not os.environ.get("KEEP"):
            shutil.rmtree(d, ignore_errors=True)
        else:
            print(f"kept {d}")


if __name__ == "__main__":
    sys.exit(main())
