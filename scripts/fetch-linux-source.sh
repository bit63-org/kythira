#!/usr/bin/env bash
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Fetch Ubuntu 24.04's linux-source-6.8.0 source tarball without installing
# the package, trying several Ubuntu mirrors in turn.
#
# Usage: scripts/fetch-linux-source.sh OUT_DIR
#
# Writes OUT_DIR/linux-source-6.8.0.tar.bz2 (the tarball the package puts
# in /usr/src/linux-source-6.8.0/) and OUT_DIR/version (the package
# version, e.g. 6.8.0-163.163), and prints the version.
#
# ## Why this exists
#
# The metal QEMU jobs built their kernels from the package, installed with
# `apt-get install linux-source-6.8.0` in every job. The package is 359 MB,
# and on 2027-01-01 from about 11:00Z the runners' default mirror,
# azure.archive.ubuntu.com, served it at a few hundred kB/s: every install
# hit its 900 s timeout three times and the jobs failed, on main and on
# every pull request, while nothing in the tree had changed. The
# metal-module workflow now runs this once per workflow run and hands the
# tarball to the jobs as an artifact (GitHub's storage, not the mirror).
#
# ## How
#
# Each mirror gets its own sources list and package lists under a scratch
# directory, so the runner's apt configuration is never touched, and the
# archive is verified as apt always does: the signed Release file against
# ubuntu-archive-keyring, then the .deb against the Packages index.
# `apt-get download` fetches only the .deb; the tarball is read out of it
# with dpkg-deb, so nothing is installed. apt's progress goes to stderr:
# stdout carries only the version, which the workflow captures.
#
# Mirrors, in order: the machine's own archive when its sources name one
# directly (GitHub's hosted images name a mirror list instead, led by
# Azure's mirror, so there this starts at Canonical's archive),
# Canonical's archive, and kernel.org's mirror of it. Each attempt is bounded, so a stalled mirror costs minutes,
# not the job.

set -euo pipefail

die() {
    printf 'fetch-linux-source: %s\n' "$*" >&2
    exit 1
}
log() { printf 'fetch-linux-source: %s\n' "$*" >&2; }

[[ $# -eq 1 ]] || die "usage: $0 OUT_DIR"
out="$1"
pkg=linux-source-6.8.0
suites="noble noble-updates noble-security"
keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
[[ -r "${keyring}" ]] || die "no ${keyring}"

# The runner's configured mirror, if it has one (deb822 or one-line form).
own="$(sed -n 's|^URIs: *\(http[^ ]*archive\.ubuntu\.com/ubuntu\)/\?$|\1|p' \
    /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null | head -n 1 || true)"
mirrors=()
[[ -n "${own}" ]] && mirrors+=("${own}")
for m in http://archive.ubuntu.com/ubuntu http://mirrors.edge.kernel.org/ubuntu; do
    [[ "${m}" == "${own}" ]] || mirrors+=("${m}")
done

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir -p "${out}"

for mirror in "${mirrors[@]}"; do
    log "trying ${mirror}"
    dir="${work}/$(printf '%s' "${mirror}" | tr -c 'a-zA-Z0-9' '_')"
    mkdir -p "${dir}/lists/partial" "${dir}/archives/partial" "${dir}/deb"
    for suite in ${suites}; do
        printf 'deb [signed-by=%s] %s %s main\n' "${keyring}" "${mirror}" "${suite}"
    done >"${dir}/sources.list"
    opts=(-o "Dir::Etc::SourceList=${dir}/sources.list" -o "Dir::Etc::SourceParts=-"
        -o "Dir::State::Lists=${dir}/lists" -o "Dir::Cache::Archives=${dir}/archives"
        -o "Dir::Cache::pkgcache=" -o "Dir::Cache::srcpkgcache="
        -o "APT::Sandbox::User=root" -o "Acquire::Retries=2"
        -o "Acquire::http::Timeout=60" -o "Acquire::Languages=none")
    if ! timeout 300 sudo apt-get "${opts[@]}" update -q --error-on=any >&2; then
        log "${mirror}: apt-get update failed"
        continue
    fi
    if ! (cd "${dir}/deb" && timeout 600 sudo apt-get "${opts[@]}" download "${pkg}" >&2); then
        log "${mirror}: downloading ${pkg} failed"
        continue
    fi
    deb="$(find "${dir}/deb" -maxdepth 1 -name "${pkg}_*.deb" -print -quit)"
    [[ -n "${deb}" ]] || { log "${mirror}: no .deb written"; continue; }
    version="$(dpkg-deb -f "${deb}" Version)"
    dpkg-deb --fsys-tarfile "${deb}" |
        tar -xO "./usr/src/${pkg}/${pkg}.tar.bz2" >"${out}/${pkg}.tar.bz2"
    [[ -s "${out}/${pkg}.tar.bz2" ]] || die "${deb} holds no ${pkg}.tar.bz2"
    printf '%s\n' "${version}" >"${out}/version"
    log "${pkg} ${version} from ${mirror} ($(du -h "${out}/${pkg}.tar.bz2" | cut -f1))"
    printf '%s\n' "${version}"
    exit 0
done
die "no mirror served ${pkg}"
