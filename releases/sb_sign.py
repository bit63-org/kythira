#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Secure Boot signing without the key in this process
(.kiro/specs/image-release-pipeline/ Requirements 3.4, 4.1 and 4.4,
task 4; design "Secure Boot signing").

sbsign needs the db private key in its own memory. A fleet's db key lives
in AWS KMS and never leaves it, so this signs a UKI the way sbsign does,
but hands only the PKCS#7 signed attributes to the signer (kms_sign.py):

  1. the PE's Authenticode SHA-256 (the image less its checksum field,
     its certificate table entry and any certificate table, sections in
     file order);
  2. the SpcIndirectDataContent naming that digest, and the signed
     attributes over it: contentType, signingTime, messageDigest and
     the S/MIME capabilities OpenSSL adds, exactly as sbsign writes them;
  3. RSASSA-PKCS1-v1_5 SHA-256 over the attributes' DER, by the signer;
  4. the SignedData with the db certificate, attached as a
     WIN_CERTIFICATE at the end of the image, with the certificate table
     entry and the PE checksum updated.

The signing time is an input (--time, default SOURCE_DATE_EPOCH), so the
signed image is a function of the unsigned image, the certificate and
the key: RSA PKCS#1 v1.5 is deterministic. With a software key and the
signing time sbsign used, the result is byte-identical to sbsign's, which
is how the tests prove it (releases/tests/test_sb_sign.py); sbverify and
OVMF are what accept it.

Only images without a signature are signed: one already signed is
refused rather than given a second signature.

Usage: sb_sign.py --key REF --cert DB_PEM [--time EPOCH] IN.efi OUT.efi
       (REF as kms_sign.py: kms:KEY or file:PATH)
"""

import argparse
import base64
import datetime
import hashlib
import os
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kms_sign  # noqa: E402  (beside this file; the job has no package)


class SbSignError(Exception):
    pass


# --- DER ---------------------------------------------------------------------

def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + _len(len(content)) + content


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def set_of(*parts):
    # DER: a SET OF's elements in the order of their encodings.
    return tlv(0x31, b"".join(sorted(parts)))


def oid(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray([40 * arcs[0] + arcs[1]])
    for a in arcs[2:]:
        chunk = [a & 0x7F]
        a >>= 7
        while a:
            chunk.append(0x80 | (a & 0x7F))
            a >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def integer(n):
    b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True)
    return tlv(0x02, b)


def octets(b):
    return tlv(0x04, b)


def context(n, content, constructed=True):
    return tlv((0xA0 if constructed else 0x80) | n, content)


NULL = b"\x05\x00"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_RSA = "1.2.840.113549.1.1.1"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_SMIME_CAPABILITIES = "1.2.840.113549.1.9.15"
OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
OID_SPC_PE_IMAGE_DATA = "1.3.6.1.4.1.311.2.1.15"
SHA256_ALG = seq(oid(OID_SHA256), NULL)

# OpenSSL's default S/MIME capabilities, which PKCS7_sign() adds and so
# every sbsign signature carries: aes256, aes192, aes128 (CBC), des-ede3,
# rc2-128, rc2-64, des, rc2-40.
SMIME_CAPABILITIES = seq(
    seq(oid("2.16.840.1.101.3.4.1.42")),
    seq(oid("2.16.840.1.101.3.4.1.22")),
    seq(oid("2.16.840.1.101.3.4.1.2")),
    seq(oid("1.2.840.113549.3.7")),
    seq(oid("1.2.840.113549.3.2"), integer(128)),
    seq(oid("1.2.840.113549.3.2"), integer(64)),
    seq(oid("1.3.14.3.2.7")),
    seq(oid("1.2.840.113549.3.2"), integer(40)),
)


def read_tlv(buf, at):
    """(tag, content start, end) of the element at `at`, bounds-checked."""
    if at + 2 > len(buf):
        raise SbSignError("truncated DER")
    tag, first = buf[at], buf[at + 1]
    at += 2
    if first < 0x80:
        n = first
    else:
        k = first & 0x7F
        if k == 0 or k > 4 or at + k > len(buf):
            raise SbSignError("bad DER length")
        n = int.from_bytes(buf[at:at + k], "big")
        at += k
    if at + n > len(buf):
        raise SbSignError("truncated DER")
    return tag, at, at + n


def issuer_and_serial(cert_der):
    """IssuerAndSerialNumber of an X.509 certificate's DER."""
    tag, c, end = read_tlv(cert_der, 0)
    if tag != 0x30 or end != len(cert_der):
        raise SbSignError("the certificate is not one DER SEQUENCE")
    tag, at, _ = read_tlv(cert_der, c)  # tbsCertificate
    if tag != 0x30:
        raise SbSignError("no tbsCertificate")
    tag, _, nxt = read_tlv(cert_der, at)
    if tag == 0xA0:  # [0] version
        at = nxt
        tag, _, nxt = read_tlv(cert_der, at)
    if tag != 0x02:
        raise SbSignError("no serial number")
    serial = cert_der[at:nxt]
    tag, _, issuer_at = read_tlv(cert_der, nxt)  # signature AlgorithmIdentifier
    if tag != 0x30:
        raise SbSignError("no signature algorithm")
    tag, _, issuer_end = read_tlv(cert_der, issuer_at)
    if tag != 0x30:
        raise SbSignError("no issuer")
    return seq(cert_der[issuer_at:issuer_end], serial)


def pem_to_der(pem):
    lines = pem.decode().strip().splitlines()
    if not lines or lines[0] != "-----BEGIN CERTIFICATE-----" or \
            lines[-1] != "-----END CERTIFICATE-----":
        raise SbSignError("the db certificate is not one PEM certificate")
    return base64.b64decode("".join(lines[1:-1]), validate=True)


def certificate_public_key(cert_pem):
    p = subprocess.run(["openssl", "x509", "-noout", "-pubkey"], input=cert_pem,
                       capture_output=True, check=False)
    if p.returncode != 0:
        raise SbSignError("the db certificate does not parse")
    return p.stdout


def utc_time(epoch):
    t = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
    if not 1950 <= t.year < 2050:
        raise SbSignError("signing time outside UTCTime's 1950-2049")
    return tlv(0x17, t.strftime("%y%m%d%H%M%SZ").encode())


# --- PE ----------------------------------------------------------------------

CERT_DIRECTORY = 4
WIN_CERT_REVISION = 0x0200
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002


class Pe:
    """The few fields of a PE/COFF image Authenticode needs."""

    def __init__(self, data):
        self.data = bytearray(data)
        try:
            if data[:2] != b"MZ":
                raise SbSignError("not a PE image (no MZ)")
            pe = struct.unpack_from("<I", data, 0x3C)[0]
            if data[pe:pe + 4] != b"PE\0\0":
                raise SbSignError("not a PE image (no PE signature)")
            nsec, = struct.unpack_from("<H", data, pe + 6)
            optsz, = struct.unpack_from("<H", data, pe + 20)
            opt = pe + 24
            magic, = struct.unpack_from("<H", data, opt)
            if magic == 0x20B:
                dirs, ndirs_at = opt + 112, opt + 108
            elif magic == 0x10B:
                dirs, ndirs_at = opt + 96, opt + 92
            else:
                raise SbSignError(f"unknown optional header magic {magic:#x}")
            ndirs, = struct.unpack_from("<I", data, ndirs_at)
            if ndirs <= CERT_DIRECTORY:
                raise SbSignError("no certificate table entry")
            self.checksum_at = opt + 64
            self.cert_entry_at = dirs + 8 * CERT_DIRECTORY
            self.size_of_headers, = struct.unpack_from("<I", data, opt + 60)
            sections = []
            for i in range(nsec):
                _, _, _, raw_size, raw_ptr = struct.unpack_from("<8sIIII", data,
                                                                opt + optsz + 40 * i)
                if raw_size:
                    if raw_ptr + raw_size > len(data):
                        raise SbSignError("a section runs past the end of the image")
                    sections.append((raw_ptr, raw_size))
            self.sections = sorted(sections)
            self.cert_table = struct.unpack_from("<II", data, self.cert_entry_at)
        except struct.error as e:
            raise SbSignError("truncated PE image") from e
        if not self.size_of_headers <= len(data) or self.cert_entry_at + 8 > self.size_of_headers:
            raise SbSignError("bad PE headers")

    def authenticode_digest(self):
        d = self.data
        h = hashlib.sha256()
        h.update(d[:self.checksum_at])
        h.update(d[self.checksum_at + 4:self.cert_entry_at])
        h.update(d[self.cert_entry_at + 8:self.size_of_headers])
        end = self.size_of_headers
        for ptr, size in self.sections:
            h.update(d[ptr:ptr + size])
            end = max(end, ptr + size)
        # Data after the last section, up to a certificate table.
        tail = self.cert_table[0] if self.cert_table[1] else len(d)
        if tail > end:
            h.update(d[end:tail])
        return h.digest()

    def checksum(self):
        d = bytes(self.data)
        if len(d) % 2:
            d += b"\0"
        total = 0
        for i in range(0, len(d), 2):
            if self.checksum_at <= i < self.checksum_at + 4:
                continue
            total += d[i] | (d[i + 1] << 8)
            total = (total & 0xFFFF) + (total >> 16)
        total = (total & 0xFFFF) + (total >> 16)
        return (total + len(self.data)) & 0xFFFFFFFF


def spc_indirect_data(digest):
    obsolete = "<<<Obsolete>>>".encode("utf-16-be")
    pe_image_data = seq(tlv(0x03, b"\x00"),  # flags: an empty BIT STRING
                        context(0, context(2, context(0, obsolete, constructed=False))))
    return seq(seq(oid(OID_SPC_PE_IMAGE_DATA), pe_image_data),
               seq(SHA256_ALG, octets(digest)))


def signed_attributes(content, epoch):
    """The attributes' DER as a SET (what is signed) and as [0] (what the
    SignerInfo carries). The message digest covers the content's value:
    the SpcIndirectDataContent less its outer tag and length."""
    _, c, _ = read_tlv(content, 0)
    attrs = [
        seq(oid(OID_CONTENT_TYPE), set_of(oid(OID_SPC_INDIRECT_DATA))),
        seq(oid(OID_SIGNING_TIME), set_of(utc_time(epoch))),
        seq(oid(OID_MESSAGE_DIGEST), set_of(octets(hashlib.sha256(content[c:]).digest()))),
        seq(oid(OID_SMIME_CAPABILITIES), set_of(SMIME_CAPABILITIES)),
    ]
    as_set = set_of(*attrs)
    return as_set, bytes([0xA0]) + as_set[1:]


def sign_pe(data, key_ref, cert_pem, epoch, aws=None):
    pe = Pe(data)
    if pe.cert_table != (0, 0):
        raise SbSignError("the image is already signed")
    # sbsign pads the image to 8 bytes, and the padding is hashed.
    pad = (-len(pe.data)) % 8
    if pad:
        pe = Pe(bytes(pe.data) + b"\0" * pad)
    cert = pem_to_der(cert_pem)
    content = spc_indirect_data(pe.authenticode_digest())
    to_sign, attrs = signed_attributes(content, epoch)
    # The certificate must be the key's, or firmware would refuse what
    # this produced: kms_sign.sign proves the signature under the key's
    # own public key, and this ties that key to the certificate.
    if kms_sign.signer_for(key_ref, aws).public_key_pem().strip() != \
            certificate_public_key(cert_pem).strip():
        raise SbSignError("the db certificate is not the signing key's")
    signature = kms_sign.sign(key_ref, to_sign, "rsa-pkcs1-sha256", aws)
    signer_info = seq(integer(1), issuer_and_serial(cert), SHA256_ALG, attrs,
                      seq(oid(OID_RSA), NULL), octets(signature))
    signed_data = seq(integer(1), set_of(SHA256_ALG),
                      seq(oid(OID_SPC_INDIRECT_DATA), context(0, content)),
                      context(0, cert), set_of(signer_info))
    p7 = seq(oid(OID_SIGNED_DATA), context(0, signed_data))

    win_cert = struct.pack("<IHH", 8 + len(p7), WIN_CERT_REVISION,
                           WIN_CERT_TYPE_PKCS_SIGNED_DATA) + p7
    win_cert += b"\0" * ((-len(win_cert)) % 8)
    at = len(pe.data)
    pe.data += win_cert
    struct.pack_into("<II", pe.data, pe.cert_entry_at, at, len(win_cert))
    struct.pack_into("<I", pe.data, pe.checksum_at, 0)
    struct.pack_into("<I", pe.data, pe.checksum_at, pe.checksum())
    return bytes(pe.data)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--key", required=True, help="kms:KEY or file:PATH")
    ap.add_argument("--cert", required=True, help="the db certificate (PEM)")
    ap.add_argument("--time", type=int, default=None,
                    help="signing time, seconds since the epoch [SOURCE_DATE_EPOCH]")
    ap.add_argument("input")
    ap.add_argument("output")
    args = ap.parse_args(argv)
    epoch = args.time
    if epoch is None:
        if "SOURCE_DATE_EPOCH" not in os.environ:
            print("sb_sign: --time or SOURCE_DATE_EPOCH is required", file=sys.stderr)
            return 2
        epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    try:
        with open(args.input, "rb") as f:
            data = f.read()
        with open(args.cert, "rb") as f:
            cert = f.read()
        signed = sign_pe(data, args.key, cert, epoch)
    except (SbSignError, kms_sign.SignError, OSError, ValueError) as e:
        print(f"sb_sign: {e}", file=sys.stderr)
        return 1
    tmp = args.output + ".tmp"
    with open(tmp, "wb") as f:
        f.write(signed)
    os.replace(tmp, args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
