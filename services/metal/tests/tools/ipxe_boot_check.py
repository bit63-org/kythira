#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Boots the boot node's iPXE binary in QEMU (metal-host-lifecycle task 6a).

    ipxe_boot_check.py BUILD_SH [--src IPXE_CHECKOUT]

Builds snponly.efi twice from the same inputs in different directories
and requires the same bytes, then network-boots it in QEMU with OVMF over
QEMU's own TFTP:

1. against an HTTPS server whose certificate Kythira's CA signed, which
   must see GET /v1/boot?mac=<the VM's MAC> and whose answer iPXE runs;
2. against one whose certificate another CA signed, which iPXE must
   refuse, exiting to firmware with nothing fetched.

Exits 77 (skipped) when qemu-system-x86_64, OVMF, make or a compiler is
missing.
"""

import argparse
import http.server
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time

MAC = "52:54:00:4b:59:01"
OVMF_CODE = "/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS = "/usr/share/OVMF/OVMF_VARS_4M.fd"
# QEMU's user network: the host is 10.0.2.2 from inside the guest.
HOST_IP = "10.0.2.2"
MARKER = "kythira-metal-check: chained"


def skip(why):
    print(f"ipxe_boot_check: skipped: {why}")
    sys.exit(77)


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def make_pki(d, name):
    """A CA and a server certificate for HOST_IP that it signed."""
    ca_key, ca = os.path.join(d, f"{name}-ca.key"), os.path.join(d, f"{name}-ca.pem")
    key, csr, crt = (
        os.path.join(d, f"{name}-server.{x}") for x in ("key", "csr", "pem")
    )
    ext = os.path.join(d, f"{name}-ext.cnf")
    curve = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    run(
        [
            "openssl",
            "req",
            "-x509",
            *curve,
            "-keyout",
            ca_key,
            "-out",
            ca,
            "-days",
            "2",
            "-subj",
            f"/CN=kythira-metal-check {name} CA",
        ]
    )
    run(
        [
            "openssl",
            "req",
            "-new",
            *curve,
            "-keyout",
            key,
            "-out",
            csr,
            "-subj",
            "/CN=boot-check",
        ]
    )
    with open(ext, "w") as f:
        f.write(f"subjectAltName=IP:{HOST_IP}\nextendedKeyUsage=serverAuth\n")
    run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            csr,
            "-CA",
            ca,
            "-CAkey",
            ca_key,
            "-CAcreateserial",
            "-out",
            crt,
            "-days",
            "1",
            "-extfile",
            ext,
        ]
    )
    return ca, crt, key


class Server:
    """HTTPS on a free port answering /v1/boot with a script that echoes
    the marker; records the paths asked for."""

    def __init__(self, cert, key):
        self.paths = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.paths.append(self.path)
                body = (f"#!ipxe\necho {MARKER} mac ${{net0/mac}}\nexit 1\n").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


def build(build_sh, out, url, ca, src):
    cmd = [build_sh, "--boot-url", url, "--ca", ca, "--out", out]
    if src:
        cmd += ["--src", src]
    run(cmd)
    with open(os.path.join(out, "snponly.efi"), "rb") as f:
        return f.read()


def boot(d, efi_dir, until, seconds=240):
    """Network-boots QEMU until `until` (or 'no boot from') appears on
    the serial console; returns the console text."""
    vars_copy = os.path.join(d, "vars.fd")
    shutil.copyfile(OVMF_VARS, vars_copy)
    accel = (
        ["-accel", "kvm"]
        if os.access("/dev/kvm", os.R_OK | os.W_OK)
        else ["-accel", "tcg"]
    )
    cmd = [
        "qemu-system-x86_64",
        *accel,
        "-m",
        "256",
        "-nographic",
        "-no-reboot",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive",
        f"if=pflash,format=raw,file={vars_copy}",
        "-netdev",
        f"user,id=n0,tftp={efi_dir},bootfile=snponly.efi",
        "-device",
        f"virtio-net-pci,netdev=n0,mac={MAC},romfile=,bootindex=1",
        "-serial",
        "mon:stdio",
        "-monitor",
        "none",
    ]
    p = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    text = bytearray()
    done = threading.Event()

    def reader():
        while True:
            b = p.stdout.read1(4096)
            if not b:
                break
            text.extend(b)
            s = text.decode(errors="replace")
            if until in s or "no boot from" in s or "Shell>" in s:
                done.set()
        done.set()

    threading.Thread(target=reader, daemon=True).start()
    done.wait(seconds)
    time.sleep(1)
    p.kill()
    p.wait()
    return text.decode(errors="replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("build_sh")
    ap.add_argument("--src", default=os.environ.get("KYTHIRA_METAL_IPXE_SRC", ""))
    a = ap.parse_args()
    for tool in ("qemu-system-x86_64", "make", "gcc", "openssl", "git"):
        if shutil.which(tool) is None:
            skip(f"{tool} not found")
    for f in (OVMF_CODE, OVMF_VARS):
        if not os.path.exists(f):
            skip(f"{f} not found")

    d = tempfile.mkdtemp(prefix="ipxe-check-")
    try:
        ca, crt, key = make_pki(d, "kythira")
        _, other_crt, other_key = make_pki(d, "other")
        good = Server(crt, key)
        url = f"https://{HOST_IP}:{good.port}"

        # Same inputs, other directories (and, without --src, another
        # checkout): the same bytes.
        first = build(a.build_sh, os.path.join(d, "a"), url, ca, a.src)
        second = build(a.build_sh, os.path.join(d, "b"), url, ca, a.src)
        if first != second:
            print("FAIL: two builds of the same inputs differ")
            return 1

        console = boot(d, os.path.join(d, "a"), MARKER)
        want = f"/v1/boot?mac={MAC}"
        if want not in good.paths:
            print(f"FAIL: the boot node saw {good.paths}, expected {want}")
            print(console[-3000:])
            return 1
        if f"{MARKER} mac {MAC}" not in console:
            print("FAIL: iPXE did not run the boot node's script")
            print(console[-3000:])
            return 1
        good.close()

        # A server another CA signed for, at the same URL: refused.
        bad = Server(other_crt, other_key)
        bad_url = f"https://{HOST_IP}:{bad.port}"
        build(
            a.build_sh,
            os.path.join(d, "c"),
            bad_url,
            ca,
            a.src or os.path.join(d, "a", "ipxe-src"),
        )
        console = boot(d, os.path.join(d, "c"), MARKER)
        if bad.paths or MARKER in console:
            print(f"FAIL: iPXE trusted another CA's certificate (paths {bad.paths})")
            return 1
        if "no boot from" not in console:
            print("FAIL: iPXE did not exit to firmware after the refusal")
            print(console[-3000:])
            return 1
        bad.close()
        print("ipxe_boot_check: reproducible, chains the boot node, refuses another CA")
        return 0
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
