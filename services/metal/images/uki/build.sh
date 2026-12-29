#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds a Kythira boot image (.kiro/specs/metal-host-lifecycle/ tasks
# 6b-2 and 7b-2b): one signed Unified Kernel Image holding the kernel of
# images/kernel/, an initramfs that is the image's whole root, and the
# command line, the way antikythera's hull/build-image.sh builds hull's.
#
# Three images:
#   discovery  the init alone: it reports a machine, and also wipes one
#   host       the Kythira host image (task 7b-2b): the init, one node
#              binary as its service (khold or S3 storage), the TPM key
#              provider its TLS signs through, mke2fs for its data drives,
#              mkfs.fat for its boot cache (az-cold-start task 4), and the
#              image's service.env
#   service_vm the same content as a service VM image (task 7c-2), for
#              antikythera's host image kind `service_vm`: no UKI, but the
#              images/kernel/ service-vm kernel's vmlinux with the root
#              built in, which hull boots through its PVH entry under Cloud
#              Hypervisor from the helm disk slot (measured into PCR 13
#              there), with the host's provisioning file as its initrd. The
#              root adds /etc/kythira/service-vm naming the service.
#              `--service-vm khold` (khold-block-service task 32) builds
#              the khold one: antikythera's ak-khold beside the node
#              binary, no TPM key provider (its certificate comes through
#              helm, not metal), the storage CA instead of the boot CA,
#              and no boot node on its command line.
#
#   1. stage the root: kythira-metal-image as /init and the shared
#      libraries it needs, the CA the image trusts boot nodes by as
#      /etc/kythira/boot-ca.pem, and /etc/resolv.conf pointing at the
#      name servers the kernel's DHCP learned (/proc/net/pnp). A host
#      image adds /usr/libexec/kythira/service, /usr/sbin/mke2fs,
#      /usr/sbin/mkfs.fat (host only),
#      /usr/lib/kythira/kythira-metal-tpm.so and /etc/kythira/service.env.
#      No shell and no program but those: the build fails if one is
#      staged;
#   2. a reproducible cpio of it (mkcpio.py), zstd-compressed;
#   3. the UKI (ukify): kernel, initramfs, command line, os-release,
#      signed for Secure Boot with --key/--cert (sbsign);
#   4. pcr11: the PCR 11 value systemd-stub will leave in the TPM
#      (pcr11.py), which the init prints at boot.
#
# The command line is fixed: the serial console, `ip=dhcp` (the kernel
# brings the network up before /init runs) and `panic=10`. Under Secure
# Boot the stub ignores any command line the boot loader passes, and the
# per-host settings come in the measured provisioning file instead
# (boot_layer.hpp), so the image is the same for every machine. A
# service_vm image's command line also carries kythira.boot_url= (its
# boot node), since hull's frame names none: one image per boot node.
#
# Usage: services/metal/images/uki/build.sh --image discovery|host|service_vm
#            --init BIN --kernel BZIMAGE --ca CA_PEM --out DIR
#            (--key KEY --cert CERT | --unsigned)
#            [--service BIN --provider SO [--mkfs BIN] [--mkfat BIN]
#             [--service-env FILE]]
#            [--service-vm SERVICE --kernel-src LINUX_TREE --boot-url URL
#             [--heartbeat tcp:HOST:PORT] [-j N]]
#            [--service-vm khold --ak-khold BIN --service-env FILE
#             --kernel-src LINUX_TREE [-j N]]
#            [--console DEV] [--stub EFI_STUB]
#   --image    which image: discovery (task 6b, which also wipes, 12c),
#              host (task 7b-2b) or service_vm (task 7c-2)
#   --service  host, service_vm: the node binary the image runs
#              (khold_node, the S3 storage node, ...)
#   --service-vm service_vm: the service it is a VM of, s3_storage or
#              khold [s3_storage]
#   --ak-khold service_vm khold: antikythera's ak-khold, which runs the
#              node, gets its certificate through helm and beats hull
#   --kernel-src service_vm: the Linux tree images/kernel/build.sh builds
#              the service-vm kernel from, with this root built in; --kernel,
#              --key, --cert and --unsigned do not apply (the release signs
#              the image's antikythera descriptor with the helm image keys)
#   --provider host: the build's kythira-metal-tpm.so
#   --mkfs     host: mke2fs to format blank data drives [/usr/sbin/mke2fs]
#   --mkfat    host: mkfs.fat to format the boot cache [/usr/sbin/mkfs.fat];
#              when the default is missing (no dosfstools) the image is
#              built without it and its hosts keep netbooting every boot
#   --service-env host: KEY=VALUE settings every host of the image shares;
#              for the khold VM required, with its KYTHIRA_KHOLD_VM_*
#              settings (image_khold_vm.hpp)
#   --init     the build's kythira-metal-image
#   --kernel   images/kernel/build.sh --build's arch/x86/boot/bzImage
#   --ca       the CA boot nodes' certificates chain to (the one the iPXE
#              binary trusts, images/ipxe/build.sh --ca); for the khold
#              VM, the controller's storage CA its certificate chains to
#   --unsigned for tests only: Secure Boot refuses the image
#
# Output in --out: <image>.efi (the image), initramfs.cpio.zst, cmdline,
# pcr11 and SHA256SUMS. For service_vm: service-vm.raw (the image),
# initramfs.cpio, service-vm.sha256 (the digest systemd-stub extends PCR
# 13 with; pcr13.py folds a whole slot's) and SHA256SUMS. The same inputs and SOURCE_DATE_EPOCH give the
# same initramfs, the same unsigned UKI and so the same PCR 11; only the
# signature differs between builds (sbsign's PKCS#7 carries a signing
# time), and the stub does not measure it.

set -euo pipefail

die() {
    printf 'metal-uki: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'metal-uki: %s\n' "$*"; }
warn() { printf 'metal-uki: warning: %s\n' "$*" >&2; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
image=""
init=""
kernel=""
ca=""
out=""
key=""
cert=""
unsigned=0
service=""
provider=""
mkfs="/usr/sbin/mke2fs"
mkfat="/usr/sbin/mkfs.fat"
mkfat_given=0
service_env=""
service_vm="s3_storage"
kernel_src=""
boot_url=""
heartbeat=""
ak_khold=""
jobs="$(nproc)"
console="ttyS0,115200"
stub="/usr/lib/systemd/boot/efi/linuxx64.efi.stub"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --image) image="$2"; shift 2 ;;
        --init) init="$2"; shift 2 ;;
        --kernel) kernel="$2"; shift 2 ;;
        --ca) ca="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --key) key="$2"; shift 2 ;;
        --cert) cert="$2"; shift 2 ;;
        --unsigned) unsigned=1; shift ;;
        --service) service="$2"; shift 2 ;;
        --provider) provider="$2"; shift 2 ;;
        --mkfs) mkfs="$2"; shift 2 ;;
        --mkfat) mkfat="$2"; mkfat_given=1; shift 2 ;;
        --service-env) service_env="$2"; shift 2 ;;
        --service-vm) service_vm="$2"; shift 2 ;;
        --kernel-src) kernel_src="$2"; shift 2 ;;
        --boot-url) boot_url="$2"; shift 2 ;;
        --heartbeat) heartbeat="$2"; shift 2 ;;
        --ak-khold) ak_khold="$2"; shift 2 ;;
        -j) jobs="$2"; shift 2 ;;
        --console) console="$2"; shift 2 ;;
        --stub) stub="$2"; shift 2 ;;
        -h | --help)
            # The comment block after the copyright notice, matched by
            # content rather than by line numbers.
            awk '/^# Builds a Kythira boot image/{p=1} p&&/^#/{sub(/^# ?/,""); print; next} p{exit}' \
                "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) die "unknown argument: $1" ;;
    esac
done

case "${image}" in
    discovery)
        [[ -z "${service}${provider}${service_env}" ]] ||
            die "--service, --provider and --service-env are for --image host"
        ;;
    host | service_vm)
        [[ -f "${service}" ]] || die "--service BIN (the node binary) is required for --image ${image}"
        if [[ "${image}" == service_vm && "${service_vm}" == khold ]]; then
            [[ -z "${provider}" ]] ||
                die "--provider is not for the khold VM: its key is not in a TPM"
            [[ -f "${ak_khold}" ]] ||
                die "--ak-khold BIN (antikythera's ak-khold) is required for --service-vm khold"
            [[ -f "${service_env}" ]] ||
                die "--service-env FILE is required for --service-vm khold (its controller keys and helm slot)"
        else
            [[ -f "${provider}" ]] ||
                die "--provider SO (kythira-metal-tpm.so) is required for --image ${image}"
            [[ -z "${ak_khold}" ]] || die "--ak-khold is for --service-vm khold"
        fi
        [[ -f "${mkfs}" ]] || die "mke2fs not found: ${mkfs} (e2fsprogs)"
        if [[ ! -f "${mkfat}" ]]; then
            [[ "${mkfat_given}" == 0 ]] || die "mkfs.fat not found: ${mkfat} (dosfstools)"
            [[ "${image}" != host ]] ||
                log "no mkfs.fat at ${mkfat} (dosfstools): the image keeps no boot cache"
            mkfat=""
        fi
        [[ -z "${service_env}" || -f "${service_env}" ]] || die "no service.env at ${service_env}"
        ;;
    "") die "--image is required (discovery, host or service_vm)" ;;
    *) die "unknown image ${image}: discovery, host or service_vm" ;;
esac
[[ -f "${init}" ]] || die "--init BIN (kythira-metal-image) is required"
[[ -f "${ca}" ]] || die "--ca CA_PEM is required"
[[ -n "${out}" ]] || die "--out DIR is required"
if [[ "${image}" == service_vm ]]; then
    # The services image_init.hpp parse_service_vm_marker runs.
    [[ "${service_vm}" == s3_storage || "${service_vm}" == khold ]] ||
        die "--service-vm ${service_vm}: s3_storage or khold"
    [[ -n "${kernel_src}" && -f "${kernel_src}/Makefile" ]] ||
        die "--kernel-src LINUX_TREE is required for --image service_vm"
    [[ -z "${kernel}${key}${cert}" && "${unsigned}" -eq 0 ]] ||
        die "--kernel, --key, --cert and --unsigned are for the UKIs, not --image service_vm"
    if [[ "${service_vm}" == khold ]]; then
        # It enrolls through helm and ak-khold beats hull: neither word
        # would be read.
        [[ -z "${boot_url}${heartbeat}" ]] ||
            die "--boot-url and --heartbeat are not for the khold VM (helm enrolls it, ak-khold beats)"
    else
        # The init parses it again (image_https::parse_url); here it only
        # has to be one word the kernel's command line carries unchanged.
        [[ "${boot_url}" =~ ^https://[A-Za-z0-9._-]+(:[0-9]+)?(/[A-Za-z0-9._/-]*)?$ ]] ||
            die "--boot-url https://HOST[:PORT] is required for --image service_vm"
        [[ -z "${heartbeat}" || "${heartbeat}" =~ ^(tcp:[A-Za-z0-9._-]+|vsock:[0-9]+):[0-9]+$ ]] ||
            die "--heartbeat is tcp:HOST:PORT or vsock:CID:PORT"
    fi
    for tool in readelf sha256sum python3 openssl make; do
        command -v "${tool}" >/dev/null || die "${tool} not found (DEPENDENCIES.md, metal boot images)"
    done
    # Service VMs run only beside helm on a cardless antikythera host, and
    # an init built without CONFIG_ANTIKYTHERA_CARDLESS_HOSTS refuses to
    # run one: say what the init was built with (main.cpp's marker).
    grep -qa 'kythira-metal-image build: ANTIKYTHERA_CARDLESS_HOSTS=y' "${init}" ||
        die "${init} was built without CONFIG_ANTIKYTHERA_CARDLESS_HOSTS: it cannot run a service VM"
    log "service VM image: ${init} built with ANTIKYTHERA_CARDLESS_HOSTS=y"
else
    [[ -z "${boot_url}${heartbeat}" ]] || die "--boot-url and --heartbeat are for --image service_vm"
    [[ -z "${ak_khold}" ]] || die "--ak-khold is for --image service_vm --service-vm khold"
    [[ -f "${kernel}" ]] || die "--kernel BZIMAGE is required"
    if [[ "${unsigned}" -eq 0 ]]; then
        [[ -f "${key}" && -f "${cert}" ]] || die "--key and --cert are required (or --unsigned)"
    fi
    [[ -f "${stub}" ]] || die "EFI stub not found: ${stub} (systemd-boot-efi)"
    for tool in ukify zstd readelf sha256sum python3 openssl; do
        command -v "${tool}" >/dev/null || die "${tool} not found (DEPENDENCIES.md, metal boot images)"
    done
    [[ "${unsigned}" -eq 1 ]] || command -v sbsign >/dev/null || die "sbsign not found (sbsigntool)"
fi
openssl x509 -in "${ca}" -noout 2>/dev/null || die "${ca} is not a PEM certificate"

mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
root="${out}/rootfs"
rm -rf "${root}"
mkdir -p "${root}"/{proc,sys,dev,etc/kythira}

# --- 1. the root ------------------------------------------------------------
declare -A copied=()
interp_name=""
lib_dirs=(/lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu /lib64 /usr/lib64 /lib /usr/lib)
copy_libs() {
    local elf="$1" interp lib dir found
    interp="$(readelf -l "${elf}" | sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p')"
    if [[ -n "${interp}" && -z "${copied[${interp}]:-}" ]]; then
        mkdir -p "${root}$(dirname "${interp}")"
        cp -L "${interp}" "${root}${interp}"
        copied[${interp}]=1
        interp_name="$(basename "${interp}")"
    fi
    while read -r lib; do
        [[ -n "${copied[${lib}]:-}" ]] && continue
        # libc names the interpreter too; it is in place already.
        [[ "${lib}" == "${interp_name}" ]] && continue
        found=""
        for dir in "${lib_dirs[@]}"; do
            if [[ -e "${dir}/${lib}" ]]; then
                found="${dir}/${lib}"
                break
            fi
        done
        [[ -n "${found}" ]] || die "${lib} (needed by $(basename "${elf}")) not found"
        mkdir -p "${root}/usr/lib/x86_64-linux-gnu"
        cp -L "${found}" "${root}/usr/lib/x86_64-linux-gnu/${lib}"
        copied[${lib}]=1
        copy_libs "${found}"
    done < <(readelf -d "${elf}" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
}
[[ "$(readelf -h "${init}")" == *"Advanced Micro Devices X86-64"* ]] || die "${init} is not an x86-64 ELF"
install -m 0755 "${init}" "${root}/init"
copy_libs "${init}"
khold_vm=0
[[ "${image}" == service_vm && "${service_vm}" == khold ]] && khold_vm=1
if [[ "${khold_vm}" -eq 1 ]]; then
    # ak-khold checks the certificate helm brings it against this
    # (image_khold_vm.hpp storage_ca_path); the VM talks to no boot node.
    install -m 0644 "${ca}" "${root}/etc/kythira/storage-ca.pem"
else
    install -m 0644 "${ca}" "${root}/etc/kythira/boot-ca.pem"
fi
ln -s /proc/net/pnp "${root}/etc/resolv.conf"
if [[ "${image}" == host || "${image}" == service_vm ]]; then
    for elf in "${service}" "${provider:-${ak_khold}}" "${mkfs}"; do
        [[ "$(readelf -h "${elf}")" == *"Advanced Micro Devices X86-64"* ]] ||
            die "${elf} is not an x86-64 ELF"
    done
    install -D -m 0755 "${service}" "${root}/usr/libexec/kythira/service"
    copy_libs "${service}"
    if [[ "${khold_vm}" -eq 1 ]]; then
        # image_khold_vm.hpp ak_khold_path: the init runs it, and it runs
        # the node.
        install -D -m 0755 "${ak_khold}" "${root}/usr/libexec/kythira/ak-khold"
        copy_libs "${ak_khold}"
    else
        # OpenSSL loads the provider by the path openssl.cnf names
        # (tpm_key_provider.hpp module_path).
        install -D -m 0644 "${provider}" "${root}/usr/lib/kythira/kythira-metal-tpm.so"
        copy_libs "${provider}"
    fi
    install -D -m 0755 "${mkfs}" "${root}/usr/sbin/mke2fs"
    copy_libs "${mkfs}"
    if [[ "${image}" == host && -n "${mkfat}" ]]; then
        [[ "$(readelf -h "${mkfat}")" == *"Advanced Micro Devices X86-64"* ]] ||
            die "${mkfat} is not an x86-64 ELF"
        install -D -m 0755 "${mkfat}" "${root}/usr/sbin/mkfs.fat"
        copy_libs "${mkfat}"
    fi
    if [[ -n "${service_env}" ]]; then
        install -m 0644 "${service_env}" "${root}/etc/kythira/service.env"
    fi
    mkdir -p "${root}/var/lib/kythira" "${root}/run" "${root}/tmp"
fi
if [[ "${image}" == service_vm ]]; then
    # What makes the init a service VM's (image_init.hpp service_vm_marker),
    # and the directory hull's initrd puts the host's provisioning file in.
    printf '%s\n' "${service_vm}" >"${root}/etc/kythira/service-vm"
    chmod 0644 "${root}/etc/kythira/service-vm"
    mkdir -p "${root}/kythira"
fi

# Nothing to run but /init: no shell, remote login or package manager
# made it in, checked rather than trusted.
for forbidden in bin/sh bin/bash usr/bin/sh usr/bin/bash bin/busybox usr/bin/busybox \
    usr/sbin/sshd usr/bin/apt usr/bin/dpkg usr/bin/rpm; do
    [[ ! -e "${root}/${forbidden}" ]] || die "/${forbidden} is in the root"
done
while IFS= read -r f; do
    [[ "${f}" == "${root}/init" ]] && continue
    if [[ "${image}" == host || "${image}" == service_vm ]]; then
        case "${f}" in
            "${root}/usr/libexec/kythira/service") continue ;;
            "${root}/usr/sbin/mke2fs" | "${root}/usr/sbin/mkfs.fat") continue ;;
            "${root}/usr/libexec/kythira/ak-khold") [[ "${khold_vm}" -eq 1 ]] && continue ;;
        esac
    fi
    case "${f}" in
        "${root}"/usr/lib/x86_64-linux-gnu/* | "${root}"/lib64/*) ;;
        *) die "an executable outside the libraries is in the root: ${f#"${root}"}" ;;
    esac
done < <(find "${root}" -type f -perm /111)

# --- 2. the initramfs -------------------------------------------------------
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
cpio="${out}/initramfs.cpio"
python3 -I "${here}/mkcpio.py" --root "${root}" --out "${cpio}" \
    --node dev/console:0600:c:5:1 --node dev/null:0666:c:1:3

if [[ "${image}" == service_vm ]]; then
    # --- 3. the kernel with the root built in, which is the image -----------
    log "initramfs ${cpio}: $(stat -c %s "${cpio}") bytes"
    words=()
    if [[ "${khold_vm}" -eq 0 ]]; then
        extra="kythira.boot_url=${boot_url}"
        [[ -z "${heartbeat}" ]] || extra+=" kythira.heartbeat=${heartbeat}"
        words=(--cmdline-extra "${extra}")
    fi
    "${here}/../kernel/build.sh" --src "${kernel_src}" --out "${out}/kernel" \
        --variant service-vm --initramfs "${cpio}" "${words[@]}" --build -j "${jobs}"
    cp "${out}/kernel/vmlinux" "${out}/service-vm.raw"
    # --- 4. the measurement: what systemd-stub extends PCR 13 with ----------
    sha256sum "${out}/service-vm.raw" | cut -d' ' -f1 >"${out}/service-vm.sha256"
    (cd "${out}" && sha256sum service-vm.raw initramfs.cpio service-vm.sha256 >SHA256SUMS)
    log "service VM image ${out}/service-vm.raw ($(stat -c %s "${out}/service-vm.raw") bytes)," \
        "SHA-256 $(cat "${out}/service-vm.sha256")"
    exit 0
fi
rm -f "${cpio}.zst"
zstd -q -19 --rm "${cpio}" -o "${cpio}.zst"
log "initramfs ${cpio}.zst: $(stat -c %s "${cpio}.zst") bytes"

# --- 3. the UKI -------------------------------------------------------------
cmdline="console=${console} panic=10 ip=dhcp"
printf '%s' "${cmdline}" >"${out}/cmdline"
os_release="${out}/os-release"
printf 'ID=kythira-metal-%s\nNAME="Kythira metal %s image"\n' "${image}" "${image}" >"${os_release}"
sign_args=()
if [[ "${unsigned}" -eq 0 ]]; then
    sign_args=(--signtool=sbsign --secureboot-private-key="${key}" --secureboot-certificate="${cert}")
else
    warn "--unsigned: Secure Boot will refuse this image; for tests only"
fi
uki="${out}/${image}.efi"
rm -f "${uki}"
ukify build --linux="${kernel}" --initrd="${cpio}.zst" --stub="${stub}" --efi-arch=x64 \
    --cmdline="${cmdline}" --os-release="@${os_release}" \
    "${sign_args[@]}" --output="${uki}" >/dev/null
[[ -f "${uki}" ]] || die "ukify wrote no image"

# --- 4. the measurement -----------------------------------------------------
python3 -I "${here}/pcr11.py" "${uki}" >"${out}/pcr11"
(cd "${out}" && sha256sum "${image}.efi" initramfs.cpio.zst cmdline pcr11 >SHA256SUMS)
log "UKI ${uki}, PCR 11 $(cat "${out}/pcr11")"
