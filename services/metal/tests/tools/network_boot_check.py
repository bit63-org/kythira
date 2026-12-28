#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Takes a storage host and a diskless host from discovery to retirement
on a bridged test network whose boot node runs dnsmasq (metal-host-
lifecycle task 15b).

    network_boot_check.py --node METAL_NODE --cli KYTHIRA_METAL
        --kernel BZIMAGE --init KYTHIRA_METAL_IMAGE
        --uki-build UKI_BUILD_SH --ipxe-build IPXE_BUILD_SH [--ipxe-src DIR]

lifecycle_boot_check.py (task 15a-2) boots one machine on QEMU's user
network, whose built-in TFTP hands it iPXE. This check boots as the
design's network does (Requirements 4.1, 4.2):

- The harness runs in a network namespace of its own (it re-runs itself
  under `unshare --net`, so it needs root, and touches no host network).
  A bridge there carries one tap per machine and the boot node's address.
- The LAN's DHCP server is another dnsmasq, in a second namespace joined
  to the bridge by a veth, as a site's router would be: it gives
  addresses and nothing else.
- The boot node is `metal_node` with every layer and
  `KYTHIRA_METAL_DNSMASQ`: its own dnsmasq child answers proxyDHCP only
  (Requirement 4.1: no address is ever offered from a boot node) and
  serves the iPXE binary over TFTP (4.2). The firmware's PXE gets an
  address from the router and iPXE from the boot node. iPXE's embedded
  script then fetches the boot script over HTTPS.

Two Secure Boot OVMF machines with software TPMs run on that network at
once, both `manual` hosts whose operator the harness plays:

1. A storage host with an NVMe drive. It is discovered as unclaimed,
   registered as `khold`, provisioned, enrolled and checked, joined to
   khold, then drained, wiped and retired.
2. A diskless host with no drive and an Intel IOMMU. It is discovered,
   registered as a diskless `vm_host` (always `antikythera`),
   provisioned, enrolled and checked against a vm_host's minimums (the
   IOMMU and Secure Boot on), joined to EC2, then drained (Requirement
   16.6: a diskless host is drained once it runs no instances), wiped
   (the TPM only, there being no drives) and retired.

The khold and EC2 metal links are one mutual-TLS stub that answers every
call `done`. One discovery UKI is every image, since the init chooses what
to do from the provisioning file.

Exits 77 (skipped) when a tool is missing or the harness cannot make a
network namespace.
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lifecycle_boot_check as lc  # noqa: E402  (PKI, the machine, the node, the link)

CHILD = "KYTHIRA_METAL_NETWORK_CHECK_IN_NETNS"
BRIDGE = "kbr0"
SUBNET = "10.77.0.0"
BOOT_IP = "10.77.0.1"
ROUTER_IP = "10.77.0.2"
MACHINES = {
    "storage": {"mac": "52:54:00:4b:15:b1", "serial": "KYTHIRA-NETWORK-STORAGE",
                "tap": "ktap0", "drive": True, "iommu": False},
    "diskless": {"mac": "52:54:00:4b:15:b2", "serial": "KYTHIRA-NETWORK-DISKLESS",
                 "tap": "ktap1", "drive": False, "iommu": True},
}


def say(text):
    print(f"network_boot_check: {text}", flush=True)


def skip(why):
    print(f"network_boot_check: skipped: {why}")
    sys.exit(77)


def ip(*args):
    lc.run(["ip", *args])


# ---- the network ------------------------------------------------------------------------


class Network:
    """The bridge in this namespace, its taps, and the router's namespace
    with the LAN's DHCP server."""

    def __init__(self, d):
        self.d = d
        self.holder = self.dhcp = None
        ip("link", "set", "lo", "up")
        ip("link", "add", BRIDGE, "type", "bridge", "forward_delay", "0", "stp_state", "0")
        ip("addr", "add", f"{BOOT_IP}/24", "dev", BRIDGE)
        ip("link", "set", BRIDGE, "up")
        for m in MACHINES.values():
            ip("tuntap", "add", m["tap"], "mode", "tap")
            ip("link", "set", m["tap"], "master", BRIDGE)
            ip("link", "set", m["tap"], "up")
        # The router: a namespace held open by a process, joined by a veth.
        self.holder = subprocess.Popen(["unshare", "--net", "sleep", "infinity"])
        ns = ["nsenter", "-t", str(self.holder.pid), "-n"]
        end = time.time() + 10
        while os.readlink(f"/proc/{self.holder.pid}/ns/net") == os.readlink("/proc/self/ns/net"):
            if time.time() > end:
                raise RuntimeError("the router's namespace was not made")
            time.sleep(0.05)
        ip("link", "add", "kveth0", "type", "veth", "peer", "name", "kveth1")
        ip("link", "set", "kveth1", "netns", str(self.holder.pid))
        ip("link", "set", "kveth0", "master", BRIDGE)
        ip("link", "set", "kveth0", "up")
        lc.run([*ns, "ip", "link", "set", "lo", "up"])
        lc.run([*ns, "ip", "addr", "add", f"{ROUTER_IP}/24", "dev", "kveth1"])
        lc.run([*ns, "ip", "link", "set", "kveth1", "up"])
        self.dhcp_log = open(os.path.join(d, "router-dhcp.log"), "wb")
        self.dhcp = subprocess.Popen(
            [*ns, "dnsmasq", "--keep-in-foreground", "--log-facility=-", "--log-dhcp",
             "--conf-file=/dev/null", "--port=0", "--interface=kveth1", "--bind-interfaces",
             f"--pid-file={os.path.join(d, 'router-dhcp.pid')}",
             f"--dhcp-leasefile={os.path.join(d, 'router-dhcp.leases')}",
             "--dhcp-range=10.77.0.100,10.77.0.199,255.255.255.0,10m",
             "--dhcp-authoritative", "--dhcp-option=3", "--dhcp-option=6"],
            stdout=self.dhcp_log, stderr=subprocess.STDOUT)
        time.sleep(0.5)
        if self.dhcp.poll() is not None:
            raise RuntimeError(f"the router's DHCP server exited: {self.log()}")

    def log(self):
        self.dhcp_log.flush()
        with open(os.path.join(self.d, "router-dhcp.log"), errors="replace") as f:
            return f.read()

    def close(self):
        for p in (self.dhcp, self.holder):
            if p is not None and p.poll() is None:
                p.terminate()
                p.wait()


# ---- the operator ----------------------------------------------------------------------


def operate(node, machines, wants, seconds):
    """Plays the operator for every host in `wants` (host id: state) until
    each is in its state with no goal: each power task is done on its
    machine and confirmed. Returns the hosts and each one's tasks."""
    end = time.time() + seconds
    done = set()
    tasks = {h: [] for h in wants}
    last = {}
    reached = {}
    while time.time() < end:
        for host_id, want in wants.items():
            if host_id in reached:
                continue
            h = node.host(host_id)
            state = (h["State"], h.get("Goal", ""))
            if state != last.get(host_id):
                say(f"host {host_id}: {h['State']} (goal {h.get('Goal', 'none')})")
                last[host_id] = state
            if h["State"] == want and h.get("Goal", "none") in ("", "none"):
                reached[host_id] = h
                continue
            if h["State"] == "failed" and want != "failed":
                raise RuntimeError(f"host {host_id} failed: {h.get('FailureReason', '')}")
            task = h.get("PowerTask")
            if task and (host_id, task["Seq"]) not in done:
                say(f"operator, host {host_id}: {task['Task']}")
                tasks[host_id].append(task["Task"])
                machines[host_id].power_on()
                node.call("confirm-power-task", {"HostId": host_id, "Seq": task["Seq"]})
                done.add((host_id, task["Seq"]))
        if len(reached) == len(wants):
            return reached, tasks
        time.sleep(1)
    raise RuntimeError(f"hosts did not reach {wants}: last {last}")


# ---- the check -------------------------------------------------------------------------


def fail(why, machines=(), node=None, net=None):
    print(f"network_boot_check: FAILED: {why}")
    for name, m in machines:
        print(f"---- the {name} machine's console ----")
        print(m.console()[-5000:])
    if net is not None:
        print("---- the router's DHCP ----")
        print(net.log()[-3000:])
    if node is not None:
        print("---- the node's log ----")
        print(node.node_log()[-5000:])
    return 1


def check(a):
    for tool in ("qemu-system-x86_64", "swtpm", "virt-fw-vars", "ukify", "sbsign", "dnsmasq",
                 "ip", "nsenter", "openssl", "make", "gcc", "git", "zstd"):
        if shutil.which(tool) is None:
            skip(f"{tool} not found")
    for f in (lc.OVMF_CODE, lc.OVMF_VARS, "/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
              "/dev/net/tun", a.kernel, a.init, a.node, a.cli):
        if not os.path.exists(f):
            skip(f"{f} not found")

    d = tempfile.mkdtemp(prefix="network-check-")
    # The boot node's dnsmasq drops to its own user and serves TFTP from
    # <data>/tftp: the directories above it must let that user through.
    os.chmod(d, 0o711)
    node = link = net = None
    machines = {}
    named = []
    try:
        net = Network(d)
        ca, ca_key = lc.openssl_ca(d, "ca")
        node_crt, node_key = lc.leaf(d, "metal-1", ca, ca_key, f"IP:127.0.0.1,IP:{BOOT_IP}")
        link_crt, link_key = lc.leaf(d, "service-link", ca, ca_key, "IP:127.0.0.1")
        host_ca, host_ca_key = lc.openssl_ca(d, "hosts")
        keys = {n: lc.secure_boot_key(d, n) for n in ("pk", "kek", "db")}
        vars_fd = os.path.join(d, "vars.fd")
        lc.run(["virt-fw-vars", "--input", lc.OVMF_VARS, "--output", vars_fd,
                "--set-pk", lc.OWNER, keys["pk"][1], "--add-kek", lc.OWNER, keys["kek"][1],
                "--add-db", lc.OWNER, keys["db"][1], "--secure-boot"])

        boot_port, api_port, raft_port = lc.free_port(), lc.free_port(), lc.free_port()
        uki_dir = os.path.join(d, "uki")
        lc.run([a.uki_build, "--image", "discovery", "--init", a.init, "--kernel", a.kernel,
                "--ca", ca, "--key", keys["db"][0], "--cert", keys["db"][1], "--out", uki_dir])
        ipxe_dir = os.path.join(d, "ipxe")
        cmd = [a.ipxe_build, "--boot-url", f"https://{BOOT_IP}:{boot_port}", "--ca", ca,
               "--out", ipxe_dir, "--sign-key", keys["db"][0], "--sign-cert", keys["db"][1]]
        if a.ipxe_src:
            cmd += ["--src", a.ipxe_src]
        lc.run(cmd)
        images = os.path.join(d, "images")
        os.makedirs(images)
        with open(os.path.join(uki_dir, "discovery.efi"), "rb") as f:
            image = f.read()
        digest = hashlib.sha256(image).hexdigest()
        with open(os.path.join(images, f"{digest}.efi"), "wb") as f:
            f.write(image)
        with open(os.path.join(uki_dir, "pcr11")) as f:
            pcr11 = f.read().strip()
        keys_file = os.path.join(d, "keys")
        with open(keys_file, "w") as f:
            f.write(f"{lc.ACCESS_KEY} {lc.SECRET} 111122223333 network admin\n")

        link = lc.KholdLink(link_crt, link_key, ca)
        endpoint = f"https://127.0.0.1:{link.port}"
        env = {
            "PATH": os.environ.get("PATH", ""),
            "KYTHIRA_NODE_ID": "1",
            "KYTHIRA_NODE_PEERS": f"1=127.0.0.1:{raft_port}",
            "KYTHIRA_NODE_RAFT_BIND": "127.0.0.1",
            "KYTHIRA_NODE_RAFT_PORT": str(raft_port),
            "KYTHIRA_NODE_DATA_DIR": os.path.join(d, "data"),
            "KYTHIRA_NODE_TLS_CERT": node_crt,
            "KYTHIRA_NODE_TLS_KEY": node_key,
            "KYTHIRA_NODE_TLS_CA": ca,
            "KYTHIRA_LOG_LEVEL": "warning",
            "KYTHIRA_METAL_ROLES": "gateway,front_end,data,boot",
            "KYTHIRA_METAL_API_BIND": "127.0.0.1",
            "KYTHIRA_METAL_API_PORT": str(api_port),
            "KYTHIRA_METAL_STATIC_KEYS_FILE": keys_file,
            "KYTHIRA_METAL_WORKFLOW_INTERVAL_MS": "200",
            "KYTHIRA_METAL_BOOT_NODE_ID": "bn-1",
            "KYTHIRA_METAL_BOOT_BIND": BOOT_IP,
            "KYTHIRA_METAL_BOOT_PORT": str(boot_port),
            "KYTHIRA_METAL_BOOT_REFRESH_MS": "200",
            "KYTHIRA_METAL_IMAGE_DIR": images,
            "KYTHIRA_METAL_IPXE_BINARY": os.path.join(ipxe_dir, "snponly.efi"),
            "KYTHIRA_METAL_DISCOVERY_IMAGE": digest,
            "KYTHIRA_METAL_DNSMASQ": shutil.which("dnsmasq"),
            "KYTHIRA_METAL_DNSMASQ_SUBNET": SUBNET,
            "KYTHIRA_METAL_DNSMASQ_INTERFACE": BRIDGE,
            "KYTHIRA_METAL_HOST_CA": host_ca,
            "KYTHIRA_METAL_HOST_CA_KEY": host_ca_key,
            "KYTHIRA_METAL_HOST_CA_CHAIN": host_ca,
            "KYTHIRA_METAL_SERVICE_ENDPOINTS": f"khold={endpoint},ec2={endpoint}",
        }
        node = lc.Node(a.node, a.cli, env, d, api_port, ca)
        if not node.ready():
            return fail("the node did not answer", node=node, net=net)
        node.call("put-boot-node", {"BootNodeId": "bn-1",
                                    "CertificateFingerprint": lc.key_fingerprint(node_crt),
                                    "Address": f"{BOOT_IP}:{boot_port}"})
        images_by_role = {}
        for role in ("khold", "vm_host"):
            images_by_role[role] = node.call("put-image", {
                "Name": f"{role}-1", "Role": role, "S3Bucket": "images",
                "S3Key": f"{role}-1.efi", "Digest": digest, "Pcr11": pcr11})["ImageId"]

        # 1. Both machines unknown: each discovery boot reports it.
        by_mac = {}
        for name, spec in MACHINES.items():
            m = lc.Machine(os.path.join(d, name), ipxe_dir, vars_fd, mac=spec["mac"],
                           serial=spec["serial"], tap=spec["tap"], drive=spec["drive"],
                           iommu=spec["iommu"])
            by_mac[spec["mac"]] = (name, m)
            named.append((name, m))
            m.power_on()
        for name, m in named:
            if not m.wait_off(a.timeout // 4):
                return fail(f"the {name} machine's discovery boot did not power off", named,
                            node, net)
        unclaimed = {u["Mac"]: u for u in node.call("describe-unclaimed-hosts", {})["Reports"]}
        if set(unclaimed) != set(by_mac):
            return fail(f"the unclaimed list is {sorted(unclaimed)}, not {sorted(by_mac)}",
                        named, node, net)
        leases = net.log()
        for name, spec in MACHINES.items():
            u = unclaimed[spec["mac"]]
            if u["Serial"] != spec["serial"] or len(u.get("EkHash", "")) != 64:
                return fail(f"the {name} machine's report is wrong: {u}", named, node, net)
            acked = [ln for ln in leases.splitlines()
                     if "DHCPACK(kveth1)" in ln and spec["mac"] in ln]
            if not acked:
                return fail(f"the router never gave the {name} machine an address", named,
                            node, net)
            say(f"discovered the {name} machine {spec['mac']}, EK {u['EkHash'][:16]}..., "
                f"its address from the router ({acked[0].split()[-2]})")

        # 2. Registered from the reports and provisioned into service together.
        ids = {}
        for name, spec in MACHINES.items():
            u = unclaimed[spec["mac"]]
            storage = spec["drive"]
            ids[name] = node.call("register-host", {
                "Class": "storage" if storage else "diskless",
                "Role": "khold" if storage else "vm_host",
                "Kind": "linux" if storage else "antikythera",
                "Identity": {"Macs": u["Macs"], "Serial": u["Serial"], "EkHash": u["EkHash"]},
                "Power": {"Driver": "manual"},
                "ImageId": images_by_role["khold" if storage else "vm_host"],
                "BootNode": "bn-1"})["HostId"]
        machines = {ids[name]: m for name, m in named}
        for host_id in ids.values():
            node.call("provision-host", {"HostId": host_id})
        hosts, _ = operate(node, machines, {h: "in_service" for h in ids.values()}, a.timeout // 2)
        for name, m in named:
            m.wait_off(120)
            console = m.console()
            for want in ("kythira-metal-image: enrolled: certificate until",
                         "kythira-metal-image: self-checks taken"):
                if want not in console:
                    return fail(f"the {name} machine's role boot never said {want!r}", named,
                                node, net)
        storage_h, diskless_h = hosts[ids["storage"]], hosts[ids["diskless"]]
        s_checks, d_checks = storage_h.get("Checks", {}), diskless_h.get("Checks", {})
        if not any(dr.get("Healthy") for dr in s_checks.get("Drives", [])):
            return fail(f"the storage host's checks show no healthy drive: {s_checks}", named,
                        node, net)
        if d_checks.get("Drives") or not d_checks.get("Iommu") or not d_checks.get("SecureBoot"):
            return fail(f"the diskless host's checks are not a vm_host's: {d_checks}", named,
                        node, net)
        joined = {(r["Service"], r["Host"]["HostId"]) for r in link.requests
                  if r["Call"] == "join"}
        if ("khold", ids["storage"]) not in joined or ("ec2", ids["diskless"]) not in joined:
            return fail(f"the joins were {sorted(joined)}", named, node, net)
        say(f"both in service: storage host {ids['storage']} joined khold, diskless host "
            f"{ids['diskless']} joined EC2 with the IOMMU on")

        # 3. Deprovisioned together: drained, revoked, wiped, retired.
        for host_id in ids.values():
            node.call("deprovision-host", {"HostId": host_id})
        hosts, tasks = operate(node, machines, {h: "retired" for h in ids.values()},
                               a.timeout // 2)
        for name, m in named:
            m.wait_off(120)
            host_id = ids[name]
            if not any("to wipe it" in t for t in tasks[host_id]):
                return fail(f"the {name} host got no wipe task: {tasks[host_id]}", named, node,
                            net)
            if "kythira-metal-image: wipe report accepted" not in m.console():
                return fail(f"the {name} host's wipe report was not accepted", named, node, net)
            wipe = hosts[host_id].get("Wipe", {})
            if not wipe.get("TpmCleared"):
                return fail(f"the {name} host's wipe cleared no TPM: {wipe}", named, node, net)
            if hosts[host_id].get("CertificateSerial") and not hosts[host_id].get(
                    "RevokedCertificateSerials"):
                return fail(f"the {name} host's certificate was not revoked", named, node, net)
        drained = {(r["Service"], r["Host"]["HostId"]) for r in link.requests
                   if r["Call"] == "drain"}
        if ("khold", ids["storage"]) not in drained or ("ec2", ids["diskless"]) not in drained:
            return fail(f"the drains were {sorted(drained)}", named, node, net)
        say(f"both retired; storage wipe {hosts[ids['storage']].get('Wipe')}, diskless wipe "
            f"{hosts[ids['diskless']].get('Wipe')}")
        print("network_boot_check: a storage host and a diskless host netbooted through the "
              "boot node's proxyDHCP and the router's DHCP, and went from discovery to "
              "retirement")
        return 0
    except (RuntimeError, subprocess.CalledProcessError) as e:
        detail = getattr(e, "stderr", "") or ""
        return fail(f"{e} {detail}", named, node, net)
    finally:
        for _, m in named:
            m.power_off()
        if node is not None:
            node.close()
        if link is not None:
            link.close()
        if net is not None:
            net.close()
        if not os.environ.get("KEEP"):
            shutil.rmtree(d, ignore_errors=True)
        else:
            print(f"kept {d}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", required=True)
    ap.add_argument("--cli", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--init", required=True)
    ap.add_argument("--uki-build", required=True)
    ap.add_argument("--ipxe-build", required=True)
    ap.add_argument("--ipxe-src", default=os.environ.get("KYTHIRA_METAL_IPXE_SRC", ""))
    ap.add_argument("--timeout", type=int, default=2400)
    a = ap.parse_args()
    if os.environ.get(CHILD) != "1":
        # Into a network namespace of our own: the bridge, taps and dnsmasq
        # live and die there.
        if os.geteuid() != 0:
            skip("needs root for its network namespace (run it under sudo)")
        if shutil.which("unshare") is None:
            skip("unshare not found")
        r = subprocess.run(["unshare", "--net", "true"], capture_output=True)
        if r.returncode != 0:
            skip(f"cannot make a network namespace: {r.stderr.decode().strip()}")
        env = dict(os.environ, **{CHILD: "1"})
        return subprocess.run(["unshare", "--net", sys.executable, os.path.abspath(__file__),
                               *sys.argv[1:]], env=env).returncode
    return check(a)


if __name__ == "__main__":
    sys.exit(main())
