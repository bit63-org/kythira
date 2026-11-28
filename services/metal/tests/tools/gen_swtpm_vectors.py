#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record TPM enrollment vectors from swtpm (metal-host-lifecycle task 8).

Starts a throwaway swtpm, makes the keys and attestations a real host makes
at enrollment with tpm2-tools, and writes them as a C++ header the unit
tests check: the endorsement keys (RSA 2048 and ECC P-256, TCG default
templates), an ECDSA P-256 attestation key and an RSASSA one, PCRs 0, 2, 7,
11 and 15 extended with fixed measurements (15 with the SHA-256 of a fixed
provisioning file, as hull's init does), a quote with a fixed nonce, an
unrestricted ECDSA TLS key in the owner hierarchy, the AK's certify of it,
and a CSR whose signature the TLS key made inside the TPM.

Keys are random, so every run writes different bytes; the measurements,
nonce, credential and provisioning file are fixed. The header is checked
in; run this again only to refresh it:

    gen_swtpm_vectors.py services/metal/tests/metal_tpm_vectors.hpp

Needs swtpm and tpm2-tools (Ubuntu: apt install swtpm tpm2-tools).
"""

import hashlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

PCRS = [0, 2, 7, 11, 15]
MEASUREMENTS = {
    0: [b"platform firmware 1.2.3"],
    2: [b"option rom"],
    7: [b"secure boot: db, dbx, pk, kek"],
    11: [b"kythira host image uki .linux", b"kythira host image uki .initrd"],
}
PROVISIONING_FILE = b"server_id=7\nrole=khold\nboot=https://10.0.0.2:8443\n"
NONCE = bytes(range(0x40, 0x60))
CREDENTIAL = bytes(range(0xA0, 0xC0))
CN = "kythira-metal-host-7"
# A software endorsement key whose private scalar is derived from this
# public label, so the tests can activate a credential tpm2-tools made for
# it without a private key in the tree.
SOFT_EK_LABEL = b"kythira metal test endorsement key"


def free_port_pair():
    """A free port whose successor is free too: the swtpm TCTI always puts
    the control channel on the data port plus one."""
    for _ in range(100):
        with socket.socket() as a, socket.socket() as b:
            a.bind(("127.0.0.1", 0))
            port = a.getsockname()[1]
            try:
                b.bind(("127.0.0.1", port + 1))
            except OSError:
                continue
            return port
    sys.exit("no free port pair for swtpm")


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der(tag, body):
    return bytes([tag]) + der_len(len(body)) + body


def der_int(v):
    b = v.lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return der(0x02, b)


def tpm2b(data, at):
    n = int.from_bytes(data[at:at + 2], "big")
    return data[at + 2:at + 2 + n], at + 2 + n


def soft_ek_credential(work, ak_name):
    """tpm2_makecredential (its own software implementation, no TPM) for the
    derived P-256 key: an independent check of the KDFs and the format."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    scalar = int.from_bytes(hashlib.sha256(SOFT_EK_LABEL).digest(), "big") % order
    key = ec.derive_private_key(scalar, ec.SECP256R1())
    nums = key.public_key().public_numbers()
    with open(os.path.join(work, "soft_ek.pem"), "wb") as f:
        f.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo))
    with open(os.path.join(work, "credential.bin"), "wb") as f:
        f.write(CREDENTIAL)
    subprocess.run(["tpm2_makecredential", "-T", "none", "-G", "ecc", "-u", "soft_ek.pem",
                    "-s", "credential.bin", "-n", ak_name.hex(), "-o", "soft.cred"],
                   cwd=work, check=True, stderr=subprocess.DEVNULL)
    with open(os.path.join(work, "soft.cred"), "rb") as f:
        cred = f.read()
    assert cred[:8] == bytes.fromhex("badcc0de00000001"), "unexpected tpm2-tools file header"
    return nums.x.to_bytes(32, "big"), nums.y.to_bytes(32, "big"), cred[8:]


class Swtpm:
    """A throwaway swtpm and tpm2-tools pointed at it. Without a resource
    manager every tool leaves its transient objects loaded, and swtpm holds
    only three, so `flush` runs between steps."""

    def __init__(self):
        for tool in ("swtpm", "tpm2_quote", "openssl"):
            if shutil.which(tool) is None:
                raise FileNotFoundError(tool)
        self.work = tempfile.mkdtemp(prefix="metal-swtpm-")
        port = free_port_pair()
        self.proc = subprocess.Popen(
            ["swtpm", "socket", "--tpmstate", f"dir={self.work}", "--tpm2",
             "--server", f"type=tcp,port={port}", "--ctrl", f"type=tcp,port={port + 1}",
             "--flags", "not-need-init,startup-clear"])
        self.env = dict(os.environ, TPM2TOOLS_TCTI=f"swtpm:port={port}")
        time.sleep(1)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.proc.terminate()
        self.proc.wait()
        if not os.environ.get("KEEP"):
            shutil.rmtree(self.work, ignore_errors=True)

    def run(self, *args, **kw):
        return subprocess.run(list(args), env=self.env, cwd=self.work, check=True,
                              stdout=subprocess.PIPE, **kw).stdout

    def flush(self):
        self.run("tpm2_flushcontext", "-t")
        self.run("tpm2_flushcontext", "-s")

    def path(self, name):
        return os.path.join(self.work, name)

    def read(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()

    def write(self, name, data):
        with open(self.path(name), "wb") as f:
            f.write(data)

    def make_ek_and_ak(self, ek_alg, prefix):
        """An EK (TCG default template) and an AK under it."""
        scheme = "ecdsa" if ek_alg == "ecc" else "rsassa"
        self.run("tpm2_createek", "-c", f"{prefix}ek.ctx", "-G", ek_alg, "-u", f"{prefix}ek.pub")
        self.run("tpm2_createak", "-C", f"{prefix}ek.ctx", "-c", f"{prefix}ak.ctx", "-G",
                 ek_alg, "-g", "sha256", "-s", scheme, "-u", f"{prefix}ak.pub", "-n",
                 f"{prefix}ak.name", "-r", f"{prefix}ak.priv")
        self.flush()

    def activate(self, prefix, cred_file, out):
        """ActivateCredential with the EK's PolicySecret(endorsement)."""
        self.run("tpm2_startauthsession", "--policy-session", "-S", "session.ctx")
        self.run("tpm2_policysecret", "-S", "session.ctx", "-c", "e")
        try:
            self.run("tpm2_activatecredential", "-c", f"{prefix}ak.ctx", "-C",
                     f"{prefix}ek.ctx", "-i", cred_file, "-o", out, "-P",
                     "session:session.ctx")
        finally:
            self.run("tpm2_flushcontext", "session.ctx")
            self.flush()

    def measure(self, measurements, provisioning_file):
        for pcr, events in measurements.items():
            for event in events:
                self.run("tpm2_pcrextend",
                         f"{pcr}:sha256={hashlib.sha256(event).hexdigest()}")
        self.run("tpm2_pcrextend",
                 f"15:sha256={hashlib.sha256(provisioning_file).hexdigest()}")

    def quote(self, prefix, nonce, out):
        sel = "sha256:" + ",".join(map(str, PCRS))
        self.run("tpm2_quote", "-c", f"{prefix}ak.ctx", "-l", sel, "-q", nonce.hex(), "-m",
                 f"{out}.msg", "-s", f"{out}.sig", "-g", "sha256")
        self.flush()
        values = {}
        for pcr in PCRS:
            self.run("tpm2_pcrread", f"sha256:{pcr}", "-o", f"pcr{pcr}.bin")
            values[pcr] = self.read(f"pcr{pcr}.bin")
        return values

    def tls_key_and_csr(self, cn):
        """An unrestricted ECDSA P-256 signing key that never leaves the TPM,
        under the owner hierarchy's primary, and a CSR it signed in the TPM."""
        self.run("tpm2_createprimary", "-C", "o", "-c", "srk.ctx")
        self.flush()
        self.run("tpm2_create", "-C", "srk.ctx", "-G", "ecc256:ecdsa-sha256", "-a",
                 "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign",
                 "-u", "tls.pub", "-r", "tls.priv")
        self.flush()
        self.run("tpm2_load", "-C", "srk.ctx", "-u", "tls.pub", "-r", "tls.priv", "-c",
                 "tls.ctx")
        self.flush()
        self.run("tpm2_readpublic", "-c", "tls.ctx", "-f", "der", "-o", "tls.der")
        self.flush()
        # CertificationRequestInfo: version 0, CN, the TLS key, no attributes.
        name = der(0x30, der(0x31, der(0x30, der(0x06, bytes([0x55, 0x04, 0x03])) +
                                       der(0x0C, cn.encode()))))
        info = der(0x30, der_int(b"\x00") + name + self.read("tls.der") + bytes([0xA0, 0x00]))
        self.write("info.sha256", hashlib.sha256(info).digest())
        self.run("tpm2_sign", "-c", "tls.ctx", "-g", "sha256", "-s", "ecdsa", "-d",
                 "-o", "csr.sig", "info.sha256")
        self.flush()
        sig = self.read("csr.sig")  # TPMT_SIGNATURE: alg, hash, TPM2B r, TPM2B s
        r, at = tpm2b(sig, 4)
        s, _ = tpm2b(sig, at)
        ecdsa_with_sha256 = der(0x30, der(0x06, bytes.fromhex("2a8648ce3d040302")))
        csr = der(0x30, info + ecdsa_with_sha256 +
                  der(0x03, b"\x00" + der(0x30, der_int(r) + der_int(s))))
        pem = subprocess.run(["openssl", "req", "-inform", "DER", "-outform", "PEM"],
                             input=csr, stdout=subprocess.PIPE, check=True).stdout
        self.write("csr.pem", pem)
        return pem.decode()

    def certify(self, prefix):
        self.run("tpm2_certify", "-c", "tls.ctx", "-C", f"{prefix}ak.ctx", "-g", "sha256",
                 "-o", "certify.attest", "-s", "certify.sig")
        self.flush()


def main():
    out_path = sys.argv[1]
    with Swtpm() as tpm:
        tpm.run("tpm2_createek", "-c", "ek_rsa.ctx", "-G", "rsa", "-u", "ek_rsa.pub")
        tpm.flush()
        tpm.make_ek_and_ak("ecc", "")
        tpm.make_ek_and_ak("rsa", "rsa_")
        tpm.measure(MEASUREMENTS, PROVISIONING_FILE)
        pcr_values = tpm.quote("", NONCE, "quote")
        tpm.quote("rsa_", NONCE, "quote_rsa")
        csr_pem = tpm.tls_key_and_csr(CN)
        tpm.certify("")
        soft_x, soft_y, soft_cred = soft_ek_credential(tpm.work, tpm.read("ak.name"))
        files = {name: tpm.read(src) for name, src in [
            ("ek_rsa_public", "rsa_ek.pub"), ("ek_ecc_public", "ek.pub"),
            ("ak_public", "ak.pub"), ("ak_name", "ak.name"),
            ("ak_rsa_public", "rsa_ak.pub"), ("ak_rsa_name", "rsa_ak.name"),
            ("quote_attest", "quote.msg"), ("quote_signature", "quote.sig"),
            ("quote_rsa_attest", "quote_rsa.msg"), ("quote_rsa_signature", "quote_rsa.sig"),
            ("tls_public", "tls.pub"), ("certify_attest", "certify.attest"),
            ("certify_signature", "certify.sig")]}

    def arr(name, data):
        lines = [", ".join(f"0x{b:02x}" for b in data[i:i + 12])
                 for i in range(0, len(data), 12)]
        body = ",\n    ".join(lines)
        return f"inline const bytes {name} = {{\n    {body}}};\n"

    with open(out_path, "w") as f:
        f.write("// Copyright (c) 2026 Clark Rawlins\n"
                "// SPDX-License-Identifier: Apache-2.0\n\n"
                "#pragma once\n\n"
                "// TPM enrollment vectors recorded from swtpm by\n"
                "// services/metal/tests/tools/gen_swtpm_vectors.py (task 8). Do not edit;\n"
                "// run the generator again to refresh them.\n\n"
                "#include <kythira/metal/tpm2_wire.hpp>\n\n"
                "#include <string_view>\n\n"
                "namespace kythira::metal::test::swtpm {\n\n"
                "using tpm2::bytes;\n\n")
        f.writelines(arr(name, files[name]) for name in ("ek_rsa_public", "ek_ecc_public", "ak_public", "ak_name",
                     "ak_rsa_public", "ak_rsa_name"))
        f.write(arr("nonce", NONCE))
        f.write(arr("credential", CREDENTIAL))
        f.write(arr("provisioning_file", PROVISIONING_FILE))
        f.writelines(arr(name, files[name]) for name in ("quote_attest", "quote_signature", "quote_rsa_attest",
                     "quote_rsa_signature"))
        f.writelines(arr(f"pcr{pcr}", pcr_values[pcr]) for pcr in PCRS)
        f.writelines(arr(name, files[name]) for name in ("tls_public", "certify_attest", "certify_signature"))
        f.write(arr("soft_ek_x", soft_x))
        f.write(arr("soft_ek_y", soft_y))
        f.write(f'inline constexpr std::string_view soft_ek_label = "{SOFT_EK_LABEL.decode()}";\n')
        id_len = int.from_bytes(soft_cred[:2], "big")
        f.write(arr("soft_id_object", soft_cred[:2 + id_len]))
        f.write(arr("soft_encrypted_secret", soft_cred[2 + id_len:]))
        f.write(f'inline constexpr std::string_view common_name = "{CN}";\n')
        f.write('inline constexpr std::string_view csr_pem =\n')
        f.writelines(f'    "{line}\\n"\n' for line in csr_pem.splitlines())
        f.write("    ;\n\n}  // namespace kythira::metal::test::swtpm\n")


if __name__ == "__main__":
    main()
