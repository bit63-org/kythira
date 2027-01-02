#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Installs the arm64 libraries antikythera's BlueField-2 card image is
# cross-built against (antikythera .github/scripts/arm64-multiarch.sh's
# list) into the release builder, at the very versions the builder's
# amd64 packages have (releases/builder/Dockerfile).
#
# snapshot.ubuntu.com serves no ubuntu-ports, so arm64 packages come
# from ports.ubuntu.com, which moves. Every Multi-Arch: same package is
# pinned to the version its amd64 twin has from the snapshot, so the
# two architectures agree and the arm64 side is exactly as pinned as the
# amd64 one: once ports no longer carries a pinned version (a security
# update replaced it), the install fails, and the builder is rebuilt
# from a later SNAPSHOT rather than quietly from other libraries. Every
# index is still checked against the archive's signing keys.
#
# Usage (in the Dockerfile, as root): arm64-libs.sh PACKAGE...

set -euo pipefail

[[ $# -gt 0 ]] || { echo "usage: arm64-libs.sh PACKAGE..." >&2; exit 2; }
sources=/etc/apt/sources.list.d/ubuntu.sources
grep -q '^Architectures:' "${sources}" || sed -i '/^Types:/a Architectures: amd64' "${sources}"
# shellcheck source=/dev/null
codename="$(. /etc/os-release && echo "${VERSION_CODENAME}")"
cat >/etc/apt/sources.list.d/ubuntu-ports-arm64.sources <<SOURCES
Types: deb
URIs: https://ports.ubuntu.com/ubuntu-ports/
Suites: ${codename} ${codename}-updates ${codename}-security
Components: main universe
Architectures: arm64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SOURCES
dpkg --add-architecture arm64
apt-get update -qq

# The arm64 twin of every Multi-Arch: same package apt may install,
# installed or not on amd64, held to the amd64 snapshot's candidate.
prefs=/etc/apt/preferences.d/80-arm64-as-amd64
: >"${prefs}"
mapfile -t same < <(apt-cache dumpavail 2>/dev/null |
    awk '/^Package: /{p=$2} /^Architecture: /{a=$2} /^Multi-Arch: same/{if (a=="amd64") print p ":amd64"}' |
    sort -u)
# One apt-cache call for all of them: "NAME:" (the native architecture
# is not named) then its Candidate.
apt-cache policy "${same[@]}" 2>/dev/null | awk '
    /^[^ ].*:$/ { name = substr($0, 1, length($0) - 1); sub(/:amd64$/, "", name); next }
    /^  Candidate: / {
        if (name != "" && $2 != "(none)")
            printf "Package: %s:arm64\nPin: version %s\nPin-Priority: 1001\n\n", name, $2
        name = ""
    }' >"${prefs}"
apt-get install -y --no-install-recommends "$@"
# What was installed, for the builder's package list.
dpkg-query -W -f '${Package}:${Architecture}=${Version}\n' | grep ':arm64=' | sort
