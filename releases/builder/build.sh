#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Builds a release's images inside the release builder
# (releases/builder/Dockerfile; .kiro/specs/image-release-pipeline/ task
# 6b). The release workflow's two build jobs run exactly this, one on a
# hosted runner and one on bit63, and the compare job checks that the
# two OUT directories hold the same bytes.
#
#   1. refuses a builder whose kythira libraries were installed from
#      another vcpkg manifest than the checkout's (inputs.sha256);
#   2. builds kythira's node binaries from configs/release_defconfig with
#      g++-13, no compiler launcher (a cache hit must not decide a
#      release's bytes) and -ffile-prefix-map, so no build path is in
#      them;
#   3. builds antikythera's ak-khold, ak-image-pack and ak-image-sign
#      from the commit releases/antikythera.ref pins, with g++-14
#      (antikythera needs std::expected) and the same flags;
#   4. unpacks Ubuntu's linux-source-6.8.0 and fetches iPXE at the commit
#      services/metal/images/ipxe/build.sh pins;
#   5. runs releases/build-images.sh with the resolved profile and epoch;
#   6. runs antikythera's release/build-images.sh (once the pin has it)
#      with the same profile and epoch, and keeps in OUT/ak what the
#      sign stage reads: its manifest, its images, and the parts
#      release/assemble.sh makes the nested images from again.
#
# OUT gets build-images.sh's images and build-manifest.json, plus
# bin/ (the binaries the images were built from, which the sign stage's
# ak-image-pack and ak-image-sign come from), ak/ (antikythera's images
# and their build-manifest.json) and builder.json (the builder's package
# list digest and the two commits).
#
# Usage (in the builder, the checkouts mounted read-only):
#   releases/builder/build.sh --kythira /src/kythira \
#       --antikythera /src/antikythera --profile PROFILE_JSON \
#       --epoch SECONDS --out DIR [-j N]

set -euo pipefail

die() {
    printf 'release-builder: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'release-builder: %s\n' "$*"; }

kythira=""
antikythera=""
profile=""
epoch=""
out=""
jobs="$(nproc)"
deps=/opt/kythira-deps

while [[ $# -gt 0 ]]; do
    case "$1" in
        --kythira) kythira="$2"; shift 2 ;;
        --antikythera) antikythera="$2"; shift 2 ;;
        --profile) profile="$2"; shift 2 ;;
        --epoch) epoch="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        -j) jobs="$2"; shift 2 ;;
        -h|--help)
            awk '/^# Builds a release/{p=1} p&&/^#/{sub(/^# ?/,""); print; next} p{exit}' \
                "${BASH_SOURCE[0]}"
            exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

[[ -f "${kythira}/configs/release_defconfig" ]] || die "--kythira CHECKOUT is required"
[[ -f "${antikythera}/CMakeLists.txt" ]] || die "--antikythera CHECKOUT is required"
[[ -f "${profile}" ]] || die "--profile PROFILE_JSON is required"
[[ "${epoch}" =~ ^[0-9]+$ ]] || die "--epoch SECONDS is required"
[[ -n "${out}" ]] || die "--out DIR is required"
[[ -f "${deps}/inputs.sha256" ]] || die "not in the release builder (no ${deps}/inputs.sha256)"

# 1. The builder's libraries must be the checkout's.
want="$("${kythira}/releases/builder/deps-inputs.sh" "${kythira}")"
have="$(cat "${deps}/inputs.sha256")"
[[ "${want}" == "${have}" ]] ||
    die "the builder's libraries come from another vcpkg manifest (${have}, the checkout's is ${want}): rebuild the builder (release-builder.yml) and move releases/builder.ref"

pin="$(grep -E '^[0-9a-f]{40}$' "${kythira}/releases/antikythera.ref")"
[[ "$(wc -l <<<"${pin}")" -eq 1 ]] || die "releases/antikythera.ref holds no single commit"
ak_head="$(git -C "${antikythera}" rev-parse HEAD)"
[[ "${ak_head}" == "${pin}" ]] || die "antikythera is at ${ak_head}, releases/antikythera.ref pins ${pin}"

mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
work=/build
mkdir -p "${work}"
export SOURCE_DATE_EPOCH="${epoch}"
# Every path the compilers see is mapped to a fixed name, so a different
# checkout or build directory cannot change a byte.
prefix_map="-ffile-prefix-map=${kythira}=/kythira -ffile-prefix-map=${antikythera}=/antikythera -ffile-prefix-map=${work}=/build"

# 2. kythira's node binaries.
log "kythira $(git -C "${kythira}" rev-parse HEAD) (release_defconfig, g++-13)"
# From the checkout: genconfig.py runs in CMake's working directory, and
# kconfiglib resolves the Kconfig tree's `source` lines from there.
cd "${kythira}"
cmake -S "${kythira}" -B "${work}/kythira" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER=gcc-13 -DCMAKE_CXX_COMPILER=g++-13 \
    -DCMAKE_C_FLAGS="${prefix_map}" -DCMAKE_CXX_FLAGS="${prefix_map}" \
    -DKYTHIRA_KCONFIG="${kythira}/configs/release_defconfig" \
    -DKYTHIRA_KCONFIG_STRICT=ON \
    -DKYTHIRA_COMPILER_LAUNCHER=none \
    -DPython3_EXECUTABLE=/opt/kconfig/bin/python3 \
    -DCMAKE_PREFIX_PATH="${deps}/vcpkg_installed/x64-linux" \
    -D_VCPKG_INSTALLED_DIR="${deps}/vcpkg_installed"
cmake --build "${work}/kythira" -j"${jobs}" \
    --target khold_node s3_gateway_node kythira-metal-image kythira-metal-tpm
bin="${out}/bin"
mkdir -p "${bin}"
for t in khold_node s3_gateway_node kythira-metal-image; do
    f="$(find "${work}/kythira" -name "${t}" -type f -perm -u+x | head -n1)"
    [[ -n "${f}" ]] || die "the build made no ${t}"
    install -m 0755 "${f}" "${bin}/${t}"
done
f="$(find "${work}/kythira" -name 'kythira-metal-tpm.so' -type f | head -n1)"
[[ -n "${f}" ]] || die "the build made no kythira-metal-tpm.so"
install -m 0644 "${f}" "${bin}/kythira-metal-tpm.so"

# 3. antikythera's tools.
log "antikythera ${ak_head} (g++-14)"
cmake -S "${antikythera}" -B "${work}/antikythera" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DAK_TESTS=OFF \
    -DCMAKE_C_COMPILER=gcc-14 -DCMAKE_CXX_COMPILER=g++-14 \
    -DCMAKE_C_FLAGS="${prefix_map}" -DCMAKE_CXX_FLAGS="${prefix_map}"
ak_targets=(ak-khold ak-image-pack)
# ak-image-sign joins antikythera's main with the image signing PR; the
# sign stage needs it, the images themselves do not.
if grep -q '^ak-image-sign:' < <(ninja -C "${work}/antikythera" -t targets all); then
    ak_targets+=(ak-image-sign)
fi
ninja -C "${work}/antikythera" -j"${jobs}" "${ak_targets[@]}"
ak_bin="${out}/ak-bin"
mkdir -p "${ak_bin}"
for t in "${ak_targets[@]}"; do
    install -m 0755 "${work}/antikythera/src/${t}" "${ak_bin}/${t}"
done

# 4. The kernel and iPXE sources.
log "linux-source-6.8.0 ($(dpkg-query -W -f '${Version}' linux-source-6.8.0))"
mkdir -p "${work}/linux"
tar -xjf /usr/src/linux-source-6.8.0/linux-source-6.8.0.tar.bz2 \
    -C "${work}/linux" --strip-components=1
ipxe_repo="$(sed -n 's/^IPXE_REPO=//p' "${kythira}/services/metal/images/ipxe/build.sh")"
ipxe_commit="$(sed -n 's/^IPXE_COMMIT=//p' "${kythira}/services/metal/images/ipxe/build.sh")"
[[ "${ipxe_commit}" =~ ^[0-9a-f]{40}$ ]] || die "no IPXE_COMMIT in services/metal/images/ipxe/build.sh"
log "ipxe ${ipxe_commit}"
git init -q "${work}/ipxe"
# By commit, so a retry can only fetch the same bytes: a dropped
# connection (seen on bit63's runners) is not a reason to lose the
# hour of building above.
for attempt in 1 2 3 4; do
    git -C "${work}/ipxe" fetch -q --depth 1 "${ipxe_repo}" "${ipxe_commit}" && break
    [[ "${attempt}" -lt 4 ]] || die "could not fetch iPXE ${ipxe_commit} from ${ipxe_repo}"
    log "ipxe fetch failed (attempt ${attempt}/4); retrying in $((attempt * 15)) s"
    sleep $((attempt * 15))
done
git -C "${work}/ipxe" checkout -q --force FETCH_HEAD

# 5. The images.
"${kythira}/releases/build-images.sh" --profile "${profile}" --epoch "${epoch}" \
    --bin "${bin}" --ak-bin "${ak_bin}" --kernel-src "${work}/linux" \
    --ipxe-src "${work}/ipxe" --out "${out}" -j "${jobs}"

# 6. antikythera's images. Its build trees and kernel builds stay in
# /build; OUT/ak keeps only what the sign stage reads, so the artifact
# holds images, not trees.
# antikythera builds the test fleet's images only, until helm takes its
# host's identity from outside the image (antikythera
# host-model-profiles task 11); another fleet's release holds kythira's
# images alone until then, rather than failing.
fleet="$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["fleet"])' "${profile}")"
if [[ -x "${antikythera}/release/build-images.sh" && "${fleet}" != test ]]; then
    log "antikythera builds the test fleet only yet: fleet ${fleet}'s release holds kythira's images alone"
elif [[ -x "${antikythera}/release/build-images.sh" ]]; then
    log "antikythera's images (release/build-images.sh)"
    ak_out="${work}/ak-out"
    rm -rf "${ak_out}" "${out}/ak"
    KCONFIG_PYTHON=/opt/kconfig/bin/python3 "${antikythera}/release/build-images.sh" \
        --profile "${profile}" --epoch "${epoch}" --linux "${work}/linux" \
        --deps "${work}/ak-deps" --out "${ak_out}" -j "${jobs}"
    python3 -I - "${ak_out}" "${out}/ak" <<'PY'
import json, pathlib, shutil, sys
src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
m = json.loads((src / "build-manifest.json").read_text())
keep = {i["file"] for i in m["images"]}
# What release/assemble.sh reads besides the images: the unsigned
# descriptors, the card root's verity line, and every part.
keep |= {"helm-guest/helm-guest.raw.akhi.raw", "storage-vm/storage-vm.raw.akhi.raw",
         "card/root.verity"}
keep |= {str(p.relative_to(src)) for p in (src / "parts").rglob("*") if p.is_file()}
keep |= {str(p.relative_to(src)) for d in ("assembled",) for p in (src / d).rglob("pcr11")}
for rel in sorted(keep):
    f = src / rel
    if not f.is_file():
        continue
    (dst / rel).parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(f, dst / rel)
shutil.copy2(src / "build-manifest.json", dst / "build-manifest.json")
# The workflow artifact keeps no file modes, and release/assemble.sh
# copies images and parts into the installer's archive with theirs (a
# helm guest's vmlinux is 0755): the sign stage restores them from here
# before it assembles again.
modes = [f"{(dst / rel).stat().st_mode & 0o7777:04o} {rel}"
         for rel in sorted(keep) if (dst / rel).is_file()]
(dst / "file-modes").write_text("".join(m + "\n" for m in modes))
PY
else
    log "antikythera ${ak_head} has no release/build-images.sh: its images are not in this build"
fi

python3 - "${out}/builder.json" "$(sha256sum /opt/packages.txt | cut -d' ' -f1)" \
    "$(git -C "${kythira}" rev-parse HEAD)" "${ak_head}" "$(rustc --version)" <<'PY'
import json, sys
path, packages, kythira, antikythera, rust = sys.argv[1:]
json.dump({"packages_sha256": packages, "kythira": kythira,
           "antikythera": antikythera, "rust": rust},
          open(path, "w"), indent=2, sort_keys=True)
open(path, "a").write("\n")
PY
log "done: ${out}"
