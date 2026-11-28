#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Enroll a real TPM (swtpm) end to end (metal-host-lifecycle task 8).

The data layer's side runs in metal_tpm_tool (enrollment.hpp); the host's
side is tpm2-tools against swtpm, as a Kythira host image's init would do
it. For an RSA and an ECC endorsement key: begin (MakeCredential in our
code), ActivateCredential in the TPM, a quote with the session's nonce,
a TLS key made in the TPM with its certify and a CSR it signed, finish.
Then the same with the wrong provisioning file must be refused.

    swtpm_enrollment_check.py <path to metal_tpm_tool>

Exits 77 (ctest's skip code) when swtpm or tpm2-tools is missing.
"""

import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_swtpm_vectors as g

SKIP = 77


def enroll(tool, ek_alg, provisioning_served):
    with g.Swtpm() as tpm:
        tpm.make_ek_and_ak(ek_alg, "")
        tpm.measure(g.MEASUREMENTS, g.PROVISIONING_FILE)
        pcr11 = bytes(32)
        for event in g.MEASUREMENTS[11]:
            pcr11 = g.hashlib.sha256(pcr11 + g.hashlib.sha256(event).digest()).digest()
        tpm.write("pcr11.expected", pcr11)
        tpm.write("provisioning", provisioning_served)
        proc = subprocess.Popen([tool, tpm.work, "7"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)
        selection = proc.stdout.readline().strip()
        if selection != ",".join(map(str, g.PCRS)):
            proc.kill()
            raise SystemExit(f"unexpected PCR selection {selection!r}")
        tpm.activate("", "challenge.cred", "credential.out")
        tpm.quote("", tpm.read("nonce.bin"), "quote")
        tpm.tls_key_and_csr(g.CN)
        tpm.certify("")
        out, _ = proc.communicate("go\n")
        print(f"{ek_alg} EK: {out.strip()}")
        return proc.returncode


def main():
    tool = sys.argv[1]
    for name in ("swtpm", "tpm2_quote", "tpm2_activatecredential", "openssl"):
        if g.shutil.which(name) is None:
            print(f"skipped: {name} not installed")
            return SKIP
    rc = 0
    for ek_alg in ("ecc", "rsa"):
        if enroll(tool, ek_alg, g.PROVISIONING_FILE) != 0:
            rc = 1
    # The boot layer served another provisioning file than the host measured.
    if enroll(tool, "ecc", b"server_id=8\n") == 0:
        print("a quote of another provisioning file was accepted")
        rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
