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
#            [--variant metal|service-vm] [--initramfs CPIO] [--build] [-j N]
#   --src    a Linux source tree (kernel.org tarball or Ubuntu's
#            linux-source-6.8.0 package); not modified, output goes to
#            --out through O=
#   --out    the build directory; DIR/arch/x86/boot/bzImage with --build
#   --variant  metal (the UKIs' kernel, the default) or service-vm (task
#            7c-2): metal.config plus service-vm.config, built as the
#            vmlinux a PVH loader boots (DIR/vmlinux)
#   --initramfs  service-vm: the cpio built into the kernel
#            (CONFIG_INITRAMFS_SOURCE), which is the image's root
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
variant=metal
initramfs=""
build=0
jobs="$(nproc)"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --src) src="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --variant) variant="$2"; shift 2 ;;
        --initramfs) initramfs="$2"; shift 2 ;;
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
fragments=("${here}/metal.config")
case "${variant}" in
    metal)
        [[ -z "${initramfs}" ]] || die "--initramfs is for --variant service-vm"
        ;;
    service-vm)
        fragments+=("${here}/service-vm.config")
        [[ -n "${initramfs}" && -f "${initramfs}" ]] ||
            die "--variant service-vm needs --initramfs CPIO (the image's root)"
        initramfs="$(cd "$(dirname "${initramfs}")" && pwd)/$(basename "${initramfs}")"
        ;;
    *) die "unknown variant ${variant}: metal or service-vm" ;;
esac

# KCONFIG_ALLCONFIG pins every option the fragments name while allnoconfig
# turns everything else off. The built-in root is a fragment of its own,
# written here, since its path is this build's.
cat "${fragments[@]}" >"${out}/fragments.config"
if [[ -n "${initramfs}" ]]; then
    printf 'CONFIG_INITRAMFS_SOURCE="%s"\n' "${initramfs}" >"${out}/initramfs.config"
    cat "${out}/initramfs.config" >>"${out}/fragments.config"
fi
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
done <"${out}/fragments.config"
[[ "${bad}" -eq 0 ]] || die "the resolved config differs from the ${variant} fragments"
log "every option of the ${variant} fragments is in the resolved config"

if [[ "${build}" -eq 1 ]]; then
    if [[ "${variant}" == service-vm ]]; then
        log "building vmlinux (-j${jobs})"
        make -s -C "${src}" O="${out}" ARCH=x86_64 -j"${jobs}" vmlinux
        grep -q Xen < <(readelf -n "${out}/vmlinux") || die "${out}/vmlinux has no PVH entry note"
        log "kernel image: ${out}/vmlinux"
    else
        log "building bzImage (-j${jobs})"
        make -s -C "${src}" O="${out}" ARCH=x86_64 -j"${jobs}" bzImage
        log "kernel image: ${out}/arch/x86/boot/bzImage"
    fi
fi
