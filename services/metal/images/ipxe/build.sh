#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Builds the boot node's iPXE binary (metal-host-lifecycle task 6a,
# Requirements 3.1-3.4 and 4.2): snponly.efi from a pinned iPXE commit,
# trusting only Kythira's CA, with an embedded script that chains the
# boot node's /v1/boot. Same inputs, same bytes.
#
#   build.sh --boot-url https://boot-1.az1.example:8480 --ca ca.pem \
#            --out DIR [--src IPXE_CHECKOUT] [--jobs N] \
#            [--sign-key KEY --sign-cert CERT]
#   build.sh --boot-url URL --print-script
#
# --src is a checkout of iPXE at the pinned commit; without it the
# commit is fetched into DIR/ipxe-src. --sign-key and --sign-cert sign
# the binary with sbsign for Secure Boot (unsigned, firmware with Secure
# Boot on refuses it). DIR receives snponly.efi, embed.ipxe and
# snponly.efi.sha256.

set -euo pipefail

# iPXE v2.0.0. Bump deliberately: the digest of the binary changes.
IPXE_REPO=https://github.com/ipxe/ipxe.git
IPXE_COMMIT=12798ec29aa8a64d8675c4378b99f5fe28447afb
# The pinned commit's own date, so the build carries no wall clock.
SOURCE_DATE_EPOCH=1772812135

boot_url="" ca="" out="" src="" jobs="" sign_key="" sign_cert="" print_script=0

usage() {
    sed -n '/^# Builds/,/^# snponly.efi.sha256/p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
    echo "build.sh: $*" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --boot-url) boot_url="${2:-}"; shift 2 ;;
        --ca) ca="${2:-}"; shift 2 ;;
        --out) out="${2:-}"; shift 2 ;;
        --src) src="${2:-}"; shift 2 ;;
        --jobs) jobs="${2:-}"; shift 2 ;;
        --sign-key) sign_key="${2:-}"; shift 2 ;;
        --sign-cert) sign_cert="${2:-}"; shift 2 ;;
        --print-script) print_script=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument '$1' (see --help)" ;;
    esac
done

# The URL is baked into the binary and expanded by iPXE, so take only
# https://host[:port] with nothing iPXE or a shell would read as syntax.
[ -n "$boot_url" ] || die "--boot-url is required"
if ! [[ "$boot_url" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]] &&
   ! [[ "$boot_url" =~ ^https://\[[0-9A-Fa-f:]+\](:[0-9]{1,5})?$ ]]; then
    die "--boot-url must be https://host[:port] with no path, got '$boot_url'"
fi

# The script iPXE runs: DHCP on the interface it was loaded from (snponly
# drives only that one; each attempt retries for iPXE's own timeout),
# then the boot node's script for this MAC. Any failure exits to
# firmware, which tries its next boot entry; there is no shell to fall
# into, and a command that fails unhandled ends the script the same way.
embed_script() {
    cat <<SCRIPT
#!ipxe
# kythira-metal: chain ${boot_url}/v1/boot
dhcp || dhcp || dhcp || goto failed
chain --autofree ${boot_url}/v1/boot?mac=\${net0/mac} || goto failed
:failed
echo kythira-metal: no boot from ${boot_url}; exiting to firmware
exit 1
SCRIPT
}

if [ "$print_script" = 1 ]; then
    embed_script
    exit 0
fi

[ -n "$ca" ] || die "--ca is required"
[ -r "$ca" ] || die "--ca: cannot read '$ca'"
openssl x509 -in "$ca" -noout 2>/dev/null || die "--ca: '$ca' is not a PEM certificate"
[ -n "$out" ] || die "--out is required"
if [ -n "$sign_key$sign_cert" ] && { [ -z "$sign_key" ] || [ -z "$sign_cert" ]; }; then
    die "--sign-key and --sign-cert go together"
fi
jobs="${jobs:-$(nproc 2>/dev/null || echo 2)}"

mkdir -p "$out"
out="$(cd "$out" && pwd)"
ca="$(cd "$(dirname "$ca")" && pwd)/$(basename "$ca")"

if [ -z "$src" ]; then
    src="$out/ipxe-src"
    if [ ! -d "$src/.git" ]; then
        git init -q "$src"
        git -C "$src" remote add origin "$IPXE_REPO"
    fi
    git -C "$src" fetch -q --depth 1 origin "$IPXE_COMMIT"
    git -C "$src" checkout -q --force FETCH_HEAD
fi
[ -f "$src/src/Makefile" ] || die "--src: '$src' is not an iPXE checkout"
actual="$(git -C "$src" rev-parse HEAD 2>/dev/null || true)"
[ "$actual" = "$IPXE_COMMIT" ] ||
    die "--src: '$src' is at '${actual:-no commit}', the build pins $IPXE_COMMIT"
git -C "$src" diff --quiet HEAD -- . ':!src/config/local' ||
    die "--src: '$src' has local changes"

# The pinned tree is built from a copy with Kythira's patches applied
# (patches/, each explaining itself), so --src stays a clean checkout.
here="$(cd "$(dirname "$0")" && pwd)"
tree="$out/ipxe-tree"
rm -rf "$tree"
mkdir -p "$tree"
cp -a "$src/src" "$tree/src"
for p in "$here"/patches/*.patch; do
    [ -e "$p" ] || continue
    patch -s -p1 -d "$tree" < "$p" || die "patch $(basename "$p") does not apply to $IPXE_COMMIT"
done
src="$tree"

embed_script > "$out/embed.ipxe"

# iPXE reads its build-local settings from src/config/local; these are
# the whole of what differs from upstream's defaults.
cat > "$src/src/config/local/general.h" <<'H'
/* kythira-metal: written by services/metal/images/ipxe/build.sh. */
/* No "Press Ctrl-B" prompt: nobody at a console gets a shell. */
#undef BANNER_TIMEOUT
#define BANNER_TIMEOUT 0
#undef ROM_BANNER_TIMEOUT
#define ROM_BANNER_TIMEOUT 0
/* HTTPS only; TFTP served this binary and nothing after it. */
#undef DOWNLOAD_PROTO_TFTP
/* Commands the boot script does not use. */
#undef SHELL_CMD
#undef LOGIN_CMD
#undef CONFIG_CMD
#undef MENU_CMD
#undef FORM_CMD
#undef NVO_CMD
#undef SANBOOT_CMD
#undef FCMGMT_CMD
#undef IBMGMT_CMD
#undef IWMGMT_CMD
#undef USB_CMD
#undef VLAN_CMD
#undef SHIM_CMD
H
: > "$src/src/config/local/console.h"
: > "$src/src/config/local/crypto.h"

# TRUST replaces iPXE's built-in roots with Kythira's CA alone, so the
# boot node's certificate is the only one the chain accepts. TRUST holds
# only the CA's fingerprint; CERT embeds the CA certificate itself, which
# iPXE needs to validate a server that sends just its own. Three things
# would otherwise vary between builds of the same inputs: the build
# timestamp (SOURCE_DATE_EPOCH), VERSION's git suffix (GITVERSION, the
# same in a shallow fetch), and the build id, which iPXE takes from a
# checksum of its objects and so of the paths compiled into them; it is
# derived from the inputs here instead.
build_id="0x$( { echo "$IPXE_COMMIT"; cat "$out/embed.ipxe" "$ca" "$src/src/config/local/general.h" \
    "$here"/patches/*.patch; } |
    sha256sum | cut -c1-8)"
make -s -C "$src/src" -j"$jobs" bin-x86_64-efi/snponly.efi \
    EMBED="$out/embed.ipxe" TRUST="$ca" CERT="$ca" \
    SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" GITVERSION="${IPXE_COMMIT:0:5}" \
    BUILD_ID_CMD="echo $build_id" >/dev/null

cp "$src/src/bin-x86_64-efi/snponly.efi" "$out/snponly.efi.unsigned"
if [ -n "$sign_key" ]; then
    sbsign --key "$sign_key" --cert "$sign_cert" \
        --output "$out/snponly.efi" "$out/snponly.efi.unsigned" >/dev/null
else
    cp "$out/snponly.efi.unsigned" "$out/snponly.efi"
fi
(cd "$out" && sha256sum snponly.efi.unsigned snponly.efi > snponly.efi.sha256)
cat "$out/snponly.efi.sha256"
