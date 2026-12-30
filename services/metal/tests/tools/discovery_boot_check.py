#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Network-boots the discovery image in QEMU under Secure Boot
(metal-host-lifecycle task 6b-2).

    discovery_boot_check.py --kernel BZIMAGE --init KYTHIRA_METAL_IMAGE
        --uki-build UKI_BUILD_SH --ipxe-build IPXE_BUILD_SH [--ipxe-src DIR]

Builds the discovery UKI (images/uki/build.sh) and the iPXE binary
(images/ipxe/build.sh) for a boot node at QEMU's host address, both
signed with a db key enrolled in OVMF's Secure Boot variables, and plays
the boot node over HTTPS: /v1/boot answers a chain script of the boot
layer's shape (the provisioning file fetched as the systemd credential
beside the image, then the image chained as kythira.efi), /v1/provisioning the discovery provisioning file,
/v1/images/discovery.efi the UKI, and /v1/discovery takes the report.
The VM has a software TPM (swtpm, tpm-crb), an SMBIOS serial, a virtio
disk and an NVMe drive with serials.

1. The signed image boots under Secure Boot with the kernel locked down,
   the init prints the PCR 11 the build predicted and extends PCR 15 with
   the file the boot node served, and the report the boot node receives
   names the VM: its MAC, serial, drives and the endorsement key's hash,
   which tpm2_createek -G ecc reads from the same TPM afterwards. The
   machine then powers itself off.
2. The same image signed with a key the firmware does not hold is
   refused when iPXE chains it, and nothing is reported.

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

MAC = "52:54:00:4b:59:02"
SERIAL = "KYTHIRA-CHECK-1"
OVMF_CODE = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"
OVMF_VARS = "/usr/share/OVMF/OVMF_VARS_4M.fd"
HOST_IP = "10.0.2.2"
OWNER = "6b796b61-0000-4000-8000-00000000000b"
FAILED = "kythira-metal-check: chain failed"


def skip(why):
    print(f"discovery_boot_check: skipped: {why}")
    sys.exit(77)


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def openssl_ca(d, name):
    key, crt = os.path.join(d, f"{name}.key"), os.path.join(d, f"{name}.pem")
    run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", key, "-out", crt, "-days", "2",
         "-subj", f"/CN=kythira-metal-check {name}"])
    return crt, key


def server_cert(d, ca, ca_key):
    key, csr, crt = (os.path.join(d, f"boot-node.{x}") for x in ("key", "csr", "pem"))
    ext = os.path.join(d, "boot-node.cnf")
    run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", key, "-out", csr, "-subj", "/CN=bn-check"])
    with open(ext, "w") as f:
        f.write(f"subjectAltName=IP:{HOST_IP}\nextendedKeyUsage=serverAuth\n")
    run(["openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
         "-CAcreateserial", "-out", crt, "-days", "1", "-extfile", ext])
    return crt, key


def secure_boot_key(d, name):
    key, crt = os.path.join(d, f"{name}.key"), os.path.join(d, f"{name}.crt")
    run(["openssl", "req", "-quiet", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-new",
         "-x509", "-sha256", "-days", "1", "-subj", f"/CN=kythira-metal-check {name}/",
         "-out", crt])
    return key, crt


class BootNode:
    """The boot node's surface, as far as a discovery boot uses it."""

    def __init__(self, cert, key):
        self.paths = []
        self.reports = []
        self.image = b""
        self.provisioning = b""
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def answer(self, status, body, kind="text/plain"):
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                outer.paths.append(self.path)
                base = f"https://{HOST_IP}:{outer.port}"
                if self.path == f"/v1/boot?mac={MAC}":
                    # The boot layer's chain script (boot_layer.hpp).
                    script = (
                        "#!ipxe\n"
                        "imgfetch --name kythira.efi.extra.d/provisioning.cred "
                        f"{base}/v1/provisioning?mac=${{net0/mac}} || goto failed\n"
                        f"chain --name kythira.efi {base}/v1/images/discovery.efi"
                        " || goto failed\n"
                        ":failed\n"
                        f"echo {FAILED}\n"
                        "exit 1\n"
                    )
                    self.answer(200, script.encode())
                elif self.path == f"/v1/provisioning?mac={MAC}":
                    self.answer(200, outer.provisioning)
                elif self.path == "/v1/images/discovery.efi":
                    self.answer(200, outer.image, "application/efi")
                else:
                    self.answer(404, b"not found\n")

            def do_POST(self):
                outer.paths.append(self.path)
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n)
                if self.path == "/v1/discovery":
                    outer.reports.append(json.loads(body))
                    self.answer(200, b"{}", "application/json")
                else:
                    self.answer(404, b"not found\n")

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.provisioning = (
            "kythira-metal-discovery 1\n"
            f"mac {MAC}\n"
            "boot_node bn-check\n"
            f"boot_url https://{HOST_IP}:{self.port}\n"
        ).encode()
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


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


def boot(d, ipxe_dir, vars_fd, tpm_dir, seconds):
    """Network-boots the VM until it powers off or `seconds` pass;
    returns the console text and whether it powered off by itself."""
    vars_copy = os.path.join(d, "vars-run.fd")
    shutil.copyfile(vars_fd, vars_copy)
    sock = os.path.join(d, "swtpm.sock")
    if os.path.exists(sock):
        os.remove(sock)
    tpm = subprocess.Popen(
        ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={tpm_dir}",
         "--ctrl", f"type=unixio,path={sock}", "--terminate"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        if os.path.exists(sock):
            break
        time.sleep(0.1)
    for name, size in (("data.img", "64M"), ("nvme.img", "32M")):
        run(["truncate", "-s", size, os.path.join(d, name)])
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
        "-smbios", f"type=1,serial={SERIAL}",
        "-netdev", f"user,id=n0,tftp={ipxe_dir},bootfile=snponly.efi",
        "-device", f"virtio-net-pci,netdev=n0,mac={MAC},romfile=,bootindex=1",
        "-drive", f"file={os.path.join(d, 'data.img')},format=raw,if=none,id=data",
        "-device", "virtio-blk-pci,drive=data,serial=kythira-data",
        "-drive", f"file={os.path.join(d, 'nvme.img')},format=raw,if=none,id=nvme",
        "-device", "nvme,drive=nvme,serial=NVME-CHECK-1",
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
    powered_off = False
    deadline = time.time() + seconds
    while time.time() < deadline:
        if p.poll() is not None:
            powered_off = True
            break
        s = text.decode(errors="replace")
        if FAILED in s or "no boot from" in s or "Kernel panic" in s:
            time.sleep(1)
            break
        time.sleep(1)
    if p.poll() is None:
        p.kill()
    p.wait()
    t.join(5)
    tpm.terminate()
    tpm.wait()
    return text.decode(errors="replace").replace("\r", ""), powered_off


def created_ek_hash(tpm_dir):
    """The SHA-256 of the TPMT_PUBLIC tpm2_createek -G ecc reads from the
    TPM state the VM used, or None without tpm2-tools."""
    if shutil.which("tpm2_createek") is None:
        return None
    port = free_port()
    tpm = subprocess.Popen(
        ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={tpm_dir}",
         "--server", f"type=tcp,port={port}", "--ctrl", f"type=tcp,port={port + 1}",
         "--flags", "not-need-init,startup-clear"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        env = dict(os.environ, TPM2TOOLS_TCTI=f"swtpm:port={port}")
        pub = os.path.join(tpm_dir, "..", "ek.pub")
        ctx = os.path.join(tpm_dir, "..", "ek.ctx")
        subprocess.run(["tpm2_createek", "-G", "ecc", "-c", ctx, "-u", pub], env=env,
                       check=True, capture_output=True)
        with open(pub, "rb") as f:
            return hashlib.sha256(f.read()[2:]).hexdigest()
    finally:
        tpm.terminate()
        tpm.wait()


def fail(why, console=""):
    print(f"FAIL: {why}")
    if console:
        print(console[-4000:])
    return 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--init", required=True)
    ap.add_argument("--uki-build", required=True)
    ap.add_argument("--ipxe-build", required=True)
    ap.add_argument("--ipxe-src", default=os.environ.get("KYTHIRA_METAL_IPXE_SRC", ""))
    ap.add_argument("--timeout", type=int, default=600)
    a = ap.parse_args()
    for tool in ("qemu-system-x86_64", "swtpm", "virt-fw-vars", "ukify", "sbsign",
                 "sbattach", "openssl", "make", "gcc", "git", "zstd"):
        if shutil.which(tool) is None:
            skip(f"{tool} not found")
    for f in (OVMF_CODE, OVMF_VARS, "/usr/lib/systemd/boot/efi/linuxx64.efi.stub"):
        if not os.path.exists(f):
            skip(f"{f} not found")
    for f in (a.kernel, a.init):
        if not os.path.exists(f):
            skip(f"{f} not built")

    d = tempfile.mkdtemp(prefix="discovery-check-")
    try:
        ca, ca_key = openssl_ca(d, "ca")
        crt, key = server_cert(d, ca, ca_key)
        keys = {n: secure_boot_key(d, n) for n in ("pk", "kek", "db", "other")}
        vars_fd = os.path.join(d, "vars.fd")
        run(["virt-fw-vars", "--input", OVMF_VARS, "--output", vars_fd,
             "--set-pk", OWNER, keys["pk"][1], "--add-kek", OWNER, keys["kek"][1],
             "--add-db", OWNER, keys["db"][1], "--secure-boot"])

        node = BootNode(crt, key)
        url = f"https://{HOST_IP}:{node.port}"
        uki_dir = os.path.join(d, "uki")
        run([a.uki_build, "--image", "discovery", "--init", a.init, "--kernel", a.kernel,
             "--ca", ca, "--key", keys["db"][0], "--cert", keys["db"][1], "--out", uki_dir])
        ipxe_dir = os.path.join(d, "ipxe")
        cmd = [a.ipxe_build, "--boot-url", url, "--ca", ca, "--out", ipxe_dir,
               "--sign-key", keys["db"][0], "--sign-cert", keys["db"][1]]
        if a.ipxe_src:
            cmd += ["--src", a.ipxe_src]
        run(cmd)
        with open(os.path.join(uki_dir, "discovery.efi"), "rb") as f:
            node.image = f.read()
        with open(os.path.join(uki_dir, "pcr11")) as f:
            want_pcr11 = f.read().strip()

        # 1. The signed image.
        tpm_dir = os.path.join(d, "tpm")
        os.makedirs(tpm_dir)
        console, off = boot(d, ipxe_dir, vars_fd, tpm_dir, a.timeout)
        for want, why in (
            ("Secure boot enabled", "the image did not boot under Secure Boot"),
            ("Kernel is locked down from Kernel configuration", "the kernel is not locked down"),
            (f"kythira-metal-image: PCR 11 sha256 {want_pcr11}",
             f"the init did not print the predicted PCR 11 {want_pcr11}"),
            ("kythira-metal-image: provisioning file sha256 "
             f"{hashlib.sha256(node.provisioning).hexdigest()} extended into PCR 15",
             "the init did not measure the file the boot node served"),
            ("kythira-metal-image: discovery accepted", "the report was not accepted"),
        ):
            if want not in console:
                return fail(why, console)
        if not off:
            return fail("the machine did not power itself off", console)
        if len(node.reports) != 1:
            return fail(f"the boot node received {len(node.reports)} reports", console)
        r = node.reports[0]
        if r["mac"] != MAC or MAC not in r["macs"]:
            return fail(f"the report names MAC {r['mac']} / {r['macs']}, not {MAC}")
        if r["serial"] != SERIAL:
            return fail(f"the report's serial is {r['serial']!r}, not {SERIAL}")
        drives = {dr["serial"]: dr for dr in r["drives"]}
        if drives.get("kythira-data", {}).get("bytes") != 64 << 20:
            return fail(f"the virtio disk is missing or the wrong size: {r['drives']}")
        if drives.get("NVME-CHECK-1", {}).get("bytes") != 32 << 20:
            return fail(f"the NVMe drive is missing or the wrong size: {r['drives']}")
        if not r["cpu"]["model"] or r["cpu"]["cores"] < 1 or r["memory_bytes"] < 512 << 20:
            return fail(f"the report's CPU or memory is wrong: {r['cpu']} {r['memory_bytes']}")
        if len(r["ek_hash"]) != 64:
            return fail(f"the report has no EK hash: {r['ek_hash']!r}")
        ek = created_ek_hash(tpm_dir)
        if ek is not None and ek != r["ek_hash"]:
            return fail(f"the report's EK hash {r['ek_hash']} is not tpm2_createek's {ek}")
        print(f"discovery_boot_check: signed image reported {json.dumps(r)}")

        # 2. Signed with a key the firmware does not hold: refused.
        unsigned = os.path.join(d, "unsigned.efi")
        foreign = os.path.join(d, "foreign.efi")
        shutil.copyfile(os.path.join(uki_dir, "discovery.efi"), unsigned)
        run(["sbattach", "--remove", unsigned])
        run(["sbsign", "--key", keys["other"][0], "--cert", keys["other"][1],
             "--output", foreign, unsigned])
        with open(foreign, "rb") as f:
            node.image = f.read()
        node.reports.clear()
        node.paths.clear()
        shutil.rmtree(tpm_dir)
        os.makedirs(tpm_dir)
        console, _ = boot(d, ipxe_dir, vars_fd, tpm_dir, a.timeout)
        if "/v1/images/discovery.efi" not in node.paths:
            return fail(f"iPXE never fetched the image: {node.paths}", console)
        if "Linux version" in console or node.reports:
            return fail("the image signed with another key booted", console)
        if FAILED not in console:
            return fail("iPXE did not report the refused chain", console)
        node.close()
        print("discovery_boot_check: signed image reported its machine and powered off; "
              "another key's image was refused")
        return 0
    finally:
        if not os.environ.get("KEEP"):
            shutil.rmtree(d, ignore_errors=True)
        else:
            print(f"kept {d}")


if __name__ == "__main__":
    sys.exit(main())
