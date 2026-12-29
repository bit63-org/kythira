#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Freeze the MAC address of every Podman bridge the given containers are
# attached to, so a container that joins or leaves the network later
# cannot change it.
#
# Usage:
#   pin-bridge-mac.sh CONTAINER...
#
# Run it right after `compose up -d`, with the ids from `compose ps -q`.
# It does nothing unless $KYTHIRA_CONTAINER_RUNTIME is podman.
#
# Why: netavark 1.4 (Ubuntu 24.04's, the CI version) creates the bridge
# without setting its MAC address, so Linux gives the bridge the lowest
# MAC of its ports and changes it whenever a port joins or leaves. Every
# container on the network keeps the old address in its ARP cache for the
# gateway, 10.89.x.1, which is also where aardvark-dns listens. Until that
# entry expires (up to ~45 s while it is REACHABLE, then ~8 s of probes),
# the container's DNS queries go to a MAC nobody has, and every lookup
# fails with EAI_AGAIN, while traffic between containers, which never
# uses the gateway's MAC, carries on. Measured in the sandbox under
# rootless Podman 4.9.3: with `compose run --rm` clients coming and
# going, the forwarder lost DNS for 7-8 s each time the bridge's MAC
# changed; with the MAC set once, 70 clients later it had never changed
# and no lookup failed for longer than one 0.1 s reload of aardvark-dns.
# Docker sets its bridges' MACs itself, so it never has this.
#
# The C++ container harnesses do the same through os::real_exec
# (tests/docker_chaos/os_faults.hpp) after every command that starts
# containers.
#
# Setting the address, even to the one it already has, marks it as set by
# the user (addr_assign_type 3), and the kernel then stops recalculating
# it from the ports. The bridge goes away when its last container stops;
# run this again after starting containers on an emptied network.

set -euo pipefail

runtime="${KYTHIRA_CONTAINER_RUNTIME:-docker}"
if [ "$(basename "${runtime}")" != podman ] || [ "$#" -eq 0 ]; then
    exit 0
fi

mapfile -t networks < <("${runtime}" inspect --format \
    '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{"\n"}}{{end}}' "$@" |
    sed '/^$/d' | sort -u)

in_netns=()
if [ "$("${runtime}" info --format '{{.Host.Security.Rootless}}')" = true ]; then
    in_netns=("${runtime}" unshare --rootless-netns)
elif [ "$(id -u)" != 0 ]; then
    in_netns=(sudo -n)
fi

for net in "${networks[@]}"; do
    bridge="$("${runtime}" network inspect --format '{{.NetworkInterface}}' "${net}" 2> /dev/null || true)"
    if [ -z "${bridge}" ]; then
        continue
    fi
    # The rootless network namespace shares the host's /sys, so ask ip, not
    # /sys/class/net, for the bridge's address.
    if ! "${in_netns[@]}" sh -c '
        set -e
        mac="$(ip -o link show dev "$1" | sed -n "s/.* link\/ether \([0-9a-f:]*\) .*/\1/p")"
        test -n "${mac}"
        ip link set dev "$1" address "${mac}"
        echo "pinned bridge $1 (network $2) at ${mac}"' sh "${bridge}" "${net}"; then
        echo "warning: could not pin the MAC of bridge ${bridge} (network ${net});" \
             "its containers may lose DNS for seconds whenever a container joins or leaves" >&2
    fi
done
