#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Builds every Kythira boot image of a release, unsigned, for one fleet
# (.kiro/specs/image-release-pipeline/ Requirement 1, task 2): the
# release workflow's build jobs run this beside antikythera's
# release/build-images.sh, on two machines, and compare the results.
#
#   discovery          the discovery UKI, which also wipes (metal task 12c):
#                      packed as both kinds, discovery and wipe
#   kythira-host-khold the Kythira host UKI running khold_node
#   kythira-host-s3    the Kythira host UKI running s3_gateway_node
#   service-vm-s3      the S3 service VM image (vmlinux, root built in),
#                      carrying the fleet's cell boot name
#   service-vm-khold   the khold service VM image, with antikythera's
#                      ak-khold from the same release's antikythera build
#   ipxe               the boot node's snponly.efi for the cell boot name
#
# UKIs are built --unsigned: the sign stage signs them with the fleet's db
# key (releases/sb_sign.py), which this never sees. Every input that
# changes an image's bytes comes from the resolved profile, the binaries
# given and SOURCE_DATE_EPOCH, so two machines with the same inputs build
# the same bytes. The kernel's own build stamps are pinned from the
# epoch too (KBUILD_BUILD_TIMESTAMP, _USER, _HOST, _VERSION).
#
# Writes OUT/build-manifest.json: per image its name, kind (as
# ak-image-pack --kind spells it), service, file, size, SHA-256 and the
# PCR value it predicts (PCR 11 for a UKI; for a service VM image the
# digest systemd-stub extends PCR 13 with), plus the toolchain.
#
# Usage: releases/build-images.sh --profile RESOLVED_JSON --epoch EPOCH
#            --bin DIR --ak-bin DIR --kernel-src LINUX_TREE --out DIR
#            [--ipxe-src IPXE_CHECKOUT] [--skip NAME,...] [-j N]
#   --profile    fleet_profile.py resolve's JSON
#   --epoch      SOURCE_DATE_EPOCH for every image
#   --bin        the kythira build's kythira-metal-image,
#                kythira-metal-tpm.so, khold_node and s3_gateway_node
#                (configs/release_defconfig)
#   --ak-bin     antikythera's build of the same release: ak-khold
#   --kernel-src a Linux tree (Ubuntu's linux-source-6.8.0 in CI)
#   --ipxe-src   a checkout of iPXE's pinned commit (fetched without it)
#   --skip       leave these images out (local checks only; the release
#                workflow builds all of them)

set -euo pipefail

die() {
    printf 'release-images: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'release-images: %s\n' "$*"; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${here}/.." && pwd)"
images="${repo}/services/metal/images"
profile=""
epoch=""
bin=""
ak_bin=""
kernel_src=""
ipxe_src=""
out=""
skip=","
jobs="$(nproc)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile) profile="$2"; shift 2 ;;
        --epoch) epoch="$2"; shift 2 ;;
        --bin) bin="$2"; shift 2 ;;
        --ak-bin) ak_bin="$2"; shift 2 ;;
        --kernel-src) kernel_src="$2"; shift 2 ;;
        --ipxe-src) ipxe_src="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --skip) skip=",$2,"; shift 2 ;;
        -j) jobs="$2"; shift 2 ;;
        -h | --help)
            awk '/^# Builds every Kythira boot image/{p=1} p&&/^#/{sub(/^# ?/,""); print; next} p{exit}' \
                "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) die "unknown argument: $1" ;;
    esac
done

[[ -f "${profile}" ]] || die "--profile RESOLVED_JSON is required"
[[ "${epoch}" =~ ^[0-9]+$ ]] || die "--epoch SECONDS is required"
[[ -d "${bin}" ]] || die "--bin DIR is required"
[[ -n "${out}" ]] || die "--out DIR is required"
wanted() { [[ "${skip}" != *",$1,"* ]]; }
need_bin() { [[ -x "$1" ]] || die "$1 not found or not executable"; }

need_bin "${bin}/kythira-metal-image"
[[ -f "${bin}/kythira-metal-tpm.so" ]] || die "${bin}/kythira-metal-tpm.so not found"
if wanted kythira-host-khold || wanted service-vm-khold; then need_bin "${bin}/khold_node"; fi
if wanted kythira-host-s3 || wanted service-vm-s3; then need_bin "${bin}/s3_gateway_node"; fi
if wanted service-vm-khold; then
    [[ -d "${ak_bin}" ]] || die "--ak-bin DIR (antikythera's build) is required for service-vm-khold"
    need_bin "${ak_bin}/ak-khold"
fi
[[ -f "${kernel_src}/Makefile" ]] || die "--kernel-src LINUX_TREE is required"

mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
work="${out}/work"
rm -rf "${work}"
mkdir -p "${work}"

# --- the fleet's values -------------------------------------------------------
python3 -I - "${profile}" "${work}" <<'EOF'
import json, sys
p = json.load(open(sys.argv[1]))
work = sys.argv[2]
for key in ("boot-ca", "storage-ca"):
    open(f"{work}/{key}.pem", "w").write(p[key])
open(f"{work}/boot-url", "w").write(p["boot-url"])
# The khold VM's service.env: the node's controller keys (comma-separated,
# image_khold_vm.hpp) and the KYTHIRA_KHOLD_VM_* settings.
keys = p["khold-controller-keys"].replace(";", ",")
env = [f"KYTHIRA_KHOLD_CONTROLLER_KEYS={keys}"] + p["khold-vm-env"]
open(f"{work}/khold-vm.env", "w").write("".join(e + "\n" for e in env))
open(f"{work}/fleet", "w").write(p["fleet"])
open(f"{work}/profile-digest", "w").write(p["digest"])
EOF
boot_url="$(cat "${work}/boot-url")"
fleet="$(cat "${work}/fleet")"
log "fleet ${fleet}, profile $(cat "${work}/profile-digest"), epoch ${epoch}"

export SOURCE_DATE_EPOCH="${epoch}"
KBUILD_BUILD_TIMESTAMP="$(date -u -d "@${epoch}" '+%a %b %e %H:%M:%S UTC %Y')"
export KBUILD_BUILD_TIMESTAMP
export KBUILD_BUILD_USER=kythira KBUILD_BUILD_HOST=release KBUILD_BUILD_VERSION=1

entries="${work}/entries.jsonl"
: >"${entries}"
# entry NAME KIND SERVICE FILE PCR_KIND PCR_FILE
entry() {
    python3 -I - "$@" "${out}" >>"${entries}" <<'EOF'
import hashlib, json, os, sys
name, kind, service, path, pcr_kind, pcr_file, out = sys.argv[1:]
data = open(path, "rb").read()
pcr = open(pcr_file).read().split()[0] if pcr_file else None
print(json.dumps({
    "name": name, "kind": kind, "service": service or None,
    "file": os.path.relpath(path, out), "size": len(data),
    "sha256": hashlib.sha256(data).hexdigest(),
    "pcr": {pcr_kind: pcr} if pcr else {},
}, sort_keys=True))
EOF
}

uki=(--init "${bin}/kythira-metal-image")

if wanted discovery || wanted kythira-host-khold || wanted kythira-host-s3; then
    log "kernel (metal variant)"
    "${images}/kernel/build.sh" --src "${kernel_src}" --out "${work}/kernel" --build -j "${jobs}"
    bzimage="${work}/kernel/arch/x86/boot/bzImage"
fi

if wanted discovery; then
    log "discovery"
    "${images}/uki/build.sh" --image discovery "${uki[@]}" --kernel "${bzimage}" \
        --ca "${work}/boot-ca.pem" --out "${out}/discovery" --unsigned
    entry discovery discovery "" "${out}/discovery/discovery.efi" pcr11 "${out}/discovery/pcr11"
    # The discovery image also wipes (metal task 12c): one image, both kinds.
    entry wipe wipe "" "${out}/discovery/discovery.efi" pcr11 "${out}/discovery/pcr11"
fi

for svc in khold s3; do
    name="kythira-host-${svc}"
    wanted "${name}" || continue
    node="khold_node"
    [[ "${svc}" == s3 ]] && node="s3_gateway_node"
    log "${name}"
    "${images}/uki/build.sh" --image host "${uki[@]}" --kernel "${bzimage}" \
        --ca "${work}/boot-ca.pem" --out "${out}/${name}" --unsigned \
        --service "${bin}/${node}" --provider "${bin}/kythira-metal-tpm.so"
    entry "${name}" kythira-host "" "${out}/${name}/host.efi" pcr11 "${out}/${name}/pcr11"
done

if wanted service-vm-s3; then
    log "service-vm-s3 (boot name ${boot_url})"
    "${images}/uki/build.sh" --image service_vm "${uki[@]}" --service-vm s3_storage \
        --service "${bin}/s3_gateway_node" --provider "${bin}/kythira-metal-tpm.so" \
        --kernel-src "${kernel_src}" --boot-url "${boot_url}" --ca "${work}/boot-ca.pem" \
        --out "${out}/service-vm-s3" -j "${jobs}"
    entry service-vm-s3 service-vm s3_storage "${out}/service-vm-s3/service-vm.raw" \
        pcr13-digest "${out}/service-vm-s3/service-vm.sha256"
fi

if wanted service-vm-khold; then
    log "service-vm-khold"
    "${images}/uki/build.sh" --image service_vm "${uki[@]}" --service-vm khold \
        --service "${bin}/khold_node" --ak-khold "${ak_bin}/ak-khold" \
        --service-env "${work}/khold-vm.env" --kernel-src "${kernel_src}" \
        --ca "${work}/storage-ca.pem" --out "${out}/service-vm-khold" -j "${jobs}"
    entry service-vm-khold service-vm khold "${out}/service-vm-khold/service-vm.raw" \
        pcr13-digest "${out}/service-vm-khold/service-vm.sha256"
fi

if wanted ipxe; then
    # iPXE bakes in the boot node's origin only.
    origin="$(sed -E 's|^(https://[^/]+).*|\1|' <<<"${boot_url}")"
    log "ipxe (${origin})"
    src_args=()
    [[ -z "${ipxe_src}" ]] || src_args=(--src "${ipxe_src}")
    "${images}/ipxe/build.sh" --boot-url "${origin}" --ca "${work}/boot-ca.pem" \
        --out "${out}/ipxe" "${src_args[@]}" --jobs "${jobs}"
    # iPXE is the boot node's, not a host image kind: metal serves it.
    entry ipxe ipxe "" "${out}/ipxe/snponly.efi" "" ""
fi

python3 -I - "${entries}" "${out}/build-manifest.json" "${fleet}" "${epoch}" \
    "$(cat "${work}/profile-digest")" "${kernel_src}" <<'EOF'
import json, subprocess, sys
entries, path, fleet, epoch, profile, kernel_src = sys.argv[1:]

def first_line(*argv):
    try:
        out = subprocess.run(argv, capture_output=True, text=True, check=False).stdout
        return out.splitlines()[0].strip() if out else None
    except OSError:
        return None

images = [json.loads(line) for line in open(entries)]
manifest = {
    "format": 1,
    "repository": "kythira",
    "fleet": fleet,
    "epoch": int(epoch),
    "profile": profile,
    "images": images,
    "toolchain": {
        "cc": first_line("cc", "--version"),
        "ukify": first_line("ukify", "--version"),
        "kernel": first_line("make", "-s", "-C", kernel_src, "kernelversion"),
        "python": first_line("python3", "--version"),
    },
}
with open(path + ".tmp", "w") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
    f.write("\n")
import os
os.replace(path + ".tmp", path)
EOF
log "wrote ${out}/build-manifest.json ($(wc -l <"${entries}") images)"
