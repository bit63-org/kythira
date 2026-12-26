#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds the Kythira boot images' kernel (.kiro/specs/metal-host-lifecycle/
# task 6b-2): `make allnoconfig` with metal.config pinned, checked so that
# every option the fragment names survived Kconfig's dependency
# resolution, then (with --build) the bzImage.
#
# Usage: services/metal/images/kernel/build.sh --src LINUX_TREE --out DIR
#            [--build] [-j N]
#   --src    a Linux source tree (kernel.org tarball or Ubuntu's
#            linux-source-6.8.0 package); not modified, output goes to
#            --out through O=
#   --out    the build directory; DIR/arch/x86/boot/bzImage with --build
#   --build  also build the kernel image

set -euo pipefail

die() {
    printf 'metal-kernel: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'metal-kernel: %s\n' "$*"; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src=""
out=""
build=0
jobs="$(nproc)"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --src) src="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --build) build=1; shift ;;
        -j) jobs="$2"; shift 2 ;;
        -h | --help)
            awk '/^# Builds the Kythira boot images/{p=1} p&&/^#/{sub(/^# ?/,""); print; next} p{exit}' \
                "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -n "${src}" && -f "${src}/Makefile" && -d "${src}/scripts/kconfig" ]] ||
    die "--src LINUX_TREE is required (a Linux source tree)"
[[ -n "${out}" ]] || die "--out DIR is required"
mkdir -p "${out}"
out="$(cd "${out}" && pwd)"

# KCONFIG_ALLCONFIG pins every option the fragment names while allnoconfig
# turns everything else off.
cp "${here}/metal.config" "${out}/fragments.config"
log "resolving the config in ${out}"
make -s -C "${src}" O="${out}" ARCH=x86_64 KCONFIG_ALLCONFIG="${out}/fragments.config" allnoconfig

# Kconfig drops an option whose dependencies are off without a word; a
# kernel without its TPM or NIC drivers would boot and fail later.
bad=0
while IFS= read -r line; do
    if [[ "${line}" =~ ^(CONFIG_[A-Z0-9_]+)=(.*)$ ]]; then
        grep -qxF -- "${line}" "${out}/.config" || {
            printf 'metal-kernel: %s did not survive (%s)\n' "${line}" \
                "$(grep -E "^(# )?${BASH_REMATCH[1]}[= ]" "${out}/.config" || echo absent)" >&2
            bad=1
        }
    elif [[ "${line}" =~ ^#\ (CONFIG_[A-Z0-9_]+)\ is\ not\ set$ ]]; then
        if grep -q "^${BASH_REMATCH[1]}=" "${out}/.config"; then
            printf 'metal-kernel: %s is on, the fragment turns it off\n' "${BASH_REMATCH[1]}" >&2
            bad=1
        fi
    fi
done <"${here}/metal.config"
[[ "${bad}" -eq 0 ]] || die "the resolved config differs from metal.config"
log "every option of metal.config is in the resolved config"

if [[ "${build}" -eq 1 ]]; then
    log "building bzImage (-j${jobs})"
    make -s -C "${src}" O="${out}" ARCH=x86_64 -j"${jobs}" bzImage
    log "kernel image: ${out}/arch/x86/boot/bzImage"
fi
