# Design Document — Bare-metal host lifecycle

## Overview

```
 kythira-metal CLI / scripts
        │ HTTPS, JSON, SigV4
        ▼
 gateway     framing, limits, SigV4
        ▼
 front end   metal: action table, validation, client tokens
        ▼
 data        multi_raft, host registry on RocksDB:
             hosts │ images + expected measurements │ boot-node assignments
             leader workers: lifecycle workflows, cert renewal, drain polls
        │ mTLS, dialled out from the LAN
        ▼
 boot        (on the hosts' LAN, stateless)
             proxyDHCP │ TFTP (iPXE only) │ HTTPS: scripts, images,
             discovery, enrollment, reports │ power drivers
        │ DHCP/PXE, HTTPS                 │ Redfish / IPMI / helm link
        ▼                                 ▼
 hosts: discovery image → role image (hull, or the Kythira host image) → wipe image
```

The module is service module 13 (`METAL` Kconfig option,
`services/metal/`), opt-in like every other. The first AZ's seed is a
co-located node on a machine outside the fleet (reliant, tikhov or a
cloud instance), with the boot layer split out onto one small machine
on the hosts' LAN. Every later AZ or region is seeded from an AZ that
already exists, including a region that will be disconnected, which is
made self-sufficient before the link is cut.

## Key design decisions

### One lifecycle, two classes, two kinds

Class (storage or diskless) is a fact about the hardware; role is what
the operator chose; kind follows from the role. A `vm_host` is an
antikythera server (helm and hull) whatever its class: a storage
`vm_host` offers instance-store volumes from its drives, a diskless one
does not. `khold` and `s3_storage` run on the **Kythira host image**: a
signed, read-only UKI built the same way as hull's (no shell, no sshd,
no package manager, no writable root) that runs one Kythira node binary
with its data on the local drives. Building it like hull keeps one
image pipeline, one measurement scheme and one attestation path.

### Storage service VMs (Requirement 17)

Clark asked (2026-12-08) for a storage host whose single role runs VMs
with local storage, with EBS and S3 blocks served from VMs. The spec
keeps the bare-metal `khold` and `s3_storage` roles and adds a **service
layout** to a storage `vm_host`:

```
 storage vm_host (hull + helm)
 ├── helm (card, or helm guest on kvm)
 ├── storage VM or oar-blk board ── drives 0-1 ── instance-store volumes
 ├── khold service VM ───────────── drives 2-3 ── khold node, VF on the storage port
 ├── S3 service VM ──────────────── drives 4-5 ── S3 blob store, VF on the storage port
 └── customer instances ─────────── none by default (dedicated);
                                     the other socket only when mixed
```

The choices that keep it small:

- **hull starts service VMs, not EC2.** They follow the pattern the
  antikythera storage VM set: a signed `hull.conf` entry, an image in the
  helm disk's boot slot, started before the mailbox opens. So they need
  no controller, no instance type, no placement group and no standing
  record, and a host that comes back from a power cut serves blocks as
  soon as hull is up. EC2 sees no capacity on the host at all unless the
  operator opts it into mixing.
- **Dedicated by default, mixing only with a socket split** (Clark,
  2026-12-09). With drives passed 1:1 by VFIO on the host's own PCIe (an
  R740xd, say, with a BF2 for network and helm), nothing like a card
  stands between the storage stack and the tenants any more; only the
  hypervisor does. So a storage host with service VMs runs no tenants. An
  operator who wants to mix sets `mixed` on the layout and must give the
  service VMs the socket that owns the drives' PCIe lanes (no shared
  cores, SMT siblings or L3), locked memory from that node, and a strict
  IOMMU, with tenants on the other socket. Side channels through shared
  caches and the IOMMU's lazy flushing are what this removes; the
  hypervisor remains the boundary either way.
- **Metal owns the layout.** It is part of the host record, like the
  role was, and the provisioning file carries it into hull's
  configuration. khold and S3 never ask EC2 for a VM, and the controller
  never decides where a storage node runs.
- **Same node binaries.** The service VM image carries the node binary
  a `linux` host runs (plus `ak-khold` for khold), built as a VM image by
  the same pipeline (task 7). The khold and S3 node code cannot tell the
  placements apart, except through its certificate, which names the
  host.
- **Whole drives and a storage VF.** Drives go to the service VM by VFIO
  (each alone in its IOMMU group) and are driven by its own kernel with
  `io_uring`; storage traffic leaves on an SR-IOV VF (hull already makes
  them, antikythera #135) or a whole port, never through oar-net or the
  VPC overlay. Expected cost against bare metal: a few percent of IOPS
  and latency from VFIO interrupt delivery, and the cores and memory hull
  and helm keep (about one to two cores and a few GiB per host).
- **The host is the failure domain.** khold and S3 take the server
  identity, rack, spine and power domain from metal, so a khold replica
  and an S3 copy on one host count as one failure. At most one service VM
  per service per host keeps "different servers" meaning "different
  hosts".
- **khold reuses its antikythera role.** khold already runs on
  antikythera as `ak-khold`, a storage role helm launches, enrolled by
  `cert_request` and fed signed `VolumeLayout`s over helm's sideband
  (antikythera block-volume-service design, "The khold role on
  antikythera"). A khold service VM is that role in a VM, talking to helm
  over vsock as the antikythera storage VM does. It answers
  block-volume-service's open question "hold on a storage board vs a
  storage manager VM", and needs no new khold code path.
- **S3 enrolls through metal.** S3 has no antikythera role, so its
  service VM enrolls here like a `linux` host: a vTPM backed by hull's TPM
  proxy (antikythera `helm-kvm-guests` Requirement 7, made a hull
  component for every profile) with its own NV range, a quote over the
  host's PCRs (firmware, hull, the service VM image hull-init measured,
  and the host's provisioning file in PCR 15; the VM cannot extend them), and the same exchange as a host's (design "Enrollment wire
  format") with a certificate that adds `:service:s3_storage` to the host
  URI.

As built (task 19a): a layout change after enrollment is staged on the
host record and applied when the host next enters `booting`. On a host
in service it runs the `relayout` goal along the reprovision path, but
its drain drains only the service VMs the change removes or takes a drive
from; every other owning service is asked `absence`, whether it can do
without the host for one reboot (Requirement 12.3), which is also where
EC2 publishes a `system-reboot` event on a mixed host. Drives a change
takes from a service VM are sanitized by hull in `drained`, before the
boot that hands them on. The socket split is judged against the topology
the host reports with its checks at every boot: NUMA nodes and their
CPUs and memory, each physical core's threads, the node of each drive's
PCIe function, and whether the IOMMU is strict.

As built (task 19b): the S3 service VM's CSR is
`CN=kythira-metal-host-<id>-service-s3_storage` and its certificate
carries only `urn:kythira:metal:host:<id>:service:s3_storage`, so it can
act for S3 and for nothing the host does. Its quote adds PCR 13 (the
helm guest and service VM images systemd-stub measured beside hull) to
the host's PCRs and pins nothing. The PCRs cannot tell a service VM from
its host, so the order does: a host's enrollment is begun only while it
is `booting` or `enrolling`, before hull starts any service VM, and a
service VM's only once the host has enrolled in this boot.

As built (task 7c-1): PCR 13 is a property of a `vm_host` image, the
hull UKI together with the extra files its helm disk slot carries
(`hull-X.efi.extra.d/*.raw`, which systemd-stub measures into PCR 13 in
name order), so the catalog records it on the image (`PutImage`
`Pcr13`) rather than on the service VM image alone. A service VM's
session, attestation key and certificate live in the host record's
`service_credentials`, beside the host's own and never in place of
them: enrolling or renewing a service VM moves the host nowhere, and a
mismatched quote refuses only the VM's call, since the host's own
renewal answers for the PCRs both quote. The host entering `booting`
clears the credentials (hull starts the VMs again after the host
enrolls), and entering `wiping` or `lost` also revokes their serials.

As built (task 7c-2), the service VM image is the host image's root (the
init, the node binary, the TPM key provider, `mke2fs` and `service.env`)
plus a marker, `/etc/kythira/service-vm`, naming the one service it runs,
built into a PVH vmlinux (`images/kernel/service-vm.config`: the guest
options and a fixed command line) that Cloud Hypervisor and QEMU boot
with `-kernel`. It is no UKI: it is a file in the hull UKI's extra-file
slot, so systemd-stub measures it into PCR 13 at the host's boot and
`images/uki/pcr13.py` predicts that PCR for `PutImage`. hull hands the
VM the host's provisioning file as its initrd (`/kythira/host-
provisioning`), the one Kythira-side choice AntiKythera hull task 12
leaves open. With the marker the init extends nothing (PCR 15 holds the
host's file already), enrolls as the host's service VM through the
host's boot node, and refuses a file without a `service-vm` line for
its service or with a wipe token. The rest of the boot (drives in serial
order, the node under the VM's own certificate) is the host image's.

As built (task 7c-3), against hull task 12 as antikythera built it: the
initrd holds antikythera's binary AKPV frame (version 3, the host's
`service-vm` lines as its layout), not metal's text file. The frame
names the host (its server id is the metal host id) but no boot node,
and hull passes no command line, so the boot node's URL is built into
the image's kernel command line (`CONFIG_CMDLINE`, which overrides the
loader's) as `kythira.boot_url=`, measured into PCR 13 with the rest of
the image. While the node runs, the init writes one byte every 5 s to
hull's vsock port 2051 (host CID 2); hull fences a VM that misses three
beats after its first 60 s. The init reconnects after any failed beat,
so a hull restart costs a beat, not the VM. The text file is still read
when the initrd holds no frame.

The khold service VM (khold-block-service task 32) is built from the
same kernel and init with `--service-vm khold`: its root holds
`khold_node` and antikythera's `ak-khold`, the controller's storage CA
and no TPM key provider. Its node is not enrolled by metal: hull gives
it no vTPM, and ak-khold asks the storage CA for the node's certificate
through helm's sideband, which hull joins from the helm guest to the
VM's vsock port 2050, exactly as on a storage board. So the init, with
the `khold` marker, needs no TPM and no boot node; it takes the host
from the frame, readies the drives and runs ak-khold with the node under
it, the bus addresses, EIDs and controller keys from the image's
service.env (`image_khold_vm.hpp`). ak-khold, not the init, beats hull,
and only while the node runs.

As built (task 16a): metal never expects its own text file in an
antikythera host's PCR 15, since helm builds that host's frame. With helm
on a card or backplane the enrollment quote is the card's secure
element's and covers no PCR 15. With helm's keys in the host's TPM
(custody `tpm`) the quote covers PCR 15 and the data layer takes the
value as quoted (`pcr_policy::attest_provisioning`), recording it on the
host (`provisioning_pcr`, cleared whenever the host boots again) at
enrollment and at every renewal. An S3 service VM's policy expects that
value, so it enrolls only after its host attested this boot, and the VM
sends the frame it read (`host_frame` in the finish request): it must
measure to that PCR 15, name the host, and carry `render_service_vm_lines`
of the host record's running layout byte for byte. That is how metal
knows the layout hull runs is the one it asked for, with no report
carrying the frame back. A kvm host's helm reboots with the host, so it
must renew (or enroll) in each host boot before that boot's service VMs
can enroll.

Trade-offs the operator takes on by choosing a service VM over a `linux`
host: hull and helm upgrades and faults now touch storage; a layout
change needs a host reboot (open question 3); tier-0 storage would come
back through hull rather than a plain boot, which is why
`khold_storage_bootstrap` defaults to `linux` (Requirement 17.10). In
return the operator gets one image family and one role for every storage
host, and can rebalance between khold and S3 per host (and, on a mixed
two-socket host, customer VMs) without wiping the whole machine.

### Signed images only, data on disk only

No host installs an operating system on a drive. Every boot runs the
image the registry names for the host: fetched over the network when it
changes, otherwise from the host's local last-known-good copy
(`.kiro/specs/az-cold-start/` Requirement 4), so an upgrade is a reboot, a
role change is a drain, a wipe and a reboot, and a stolen drive holds
only data that is encrypted at rest. With the local copy a host
whose image is unchanged boots without the boot layer; the boot layer
still keeps its last committed copy of every in-service host's script
and image (Requirement 14.5) for hosts whose local copy is missing or
being replaced.

### proxyDHCP, not DHCP

A home lab's router owns DHCP, and taking it over would break the
operator's network the first time the boot node is down. proxyDHCP
answers only the PXE boot options, on UDP 67 and 4011, beside the
existing server. The boot layer runs **dnsmasq** in proxy mode with TFTP
enabled as a supervised child, configured from a file it writes, rather
than a DHCP implementation of our own: dnsmasq's PXE handling is the
best-tested there is, and keeping our own code out of the DHCP parser
removes an untrusted-input surface. Its configuration answers only MAC
addresses the data layer assigned to this boot node, plus a catch-all
that serves discovery.

TFTP serves one file, an iPXE `snponly.efi` built with Kythira's CA and
a script that fetches `https://<boot>/v1/boot?mac=${net0/mac}`. From
there everything is HTTPS. UEFI HTTP Boot clients get the same URL from
the proxyDHCP answer and skip TFTP.

As built (task 6a, `images/ipxe/build.sh`): one binary per boot node,
since dnsmasq's proxyDHCP ignores iPXE's own DHCP request (so iPXE never
learns the boot node from it) and the URL is baked in. iPXE is pinned by
commit; `TRUST` replaces its roots with Kythira's CA and `CERT` embeds the
CA certificate, which iPXE needs when the boot node sends only its own
certificate. The local configuration drops TFTP, the shell, the Ctrl-B
prompt and every command the script does not use, so a failure can only
exit to firmware. The build pins the three things that otherwise vary
(timestamp, git suffix, and the build id iPXE takes from a checksum of
its objects, which embed build paths), so the boot node can publish the
binary's digest. It is unsigned unless `--sign-key` is given: a host with
Secure Boot on needs it signed with a key its db holds, the same one the
images are signed with.

### Per-host settings in a measured provisioning file

The image is the same for every host of a role; the host's identity is
not baked in. The boot script passes a small provisioning file (server
ID, role, boot node address, data and front-end addresses, enrollment
nonce) as an extra initrd. The image's init measures it into a PCR
before reading it, which is what hull's `server-id file` mode already
requires, so the quote at enrollment covers the settings as well as the
image.

As built (task 5a), the file is plain `key value` text (`host_id`,
`role`, `kind`, `image`, `boot`, `boot_node`, `boot_url`) rendered from
registry records alone, so the data layer recomputes the PCR 15 it
expects (`boot_layer.hpp` `provisioning_pcr_for`) without asking the boot
node what it served. `boot` is the event that moved the host into
`booting` (or `wiping`): a host keeps the same file through enrollment and
into service, a reboot in service measures the same, and each reprovision
measures something new. The iPXE script fetches it before chaining the
UKI (as a systemd credential since task 6b-2, below). The boot node serves from a
snapshot of its own hosts (with the MACs other boot nodes answer, which it
ignores), keeps the last one while its uplink is down, and relays a
discovery report only while connected.

As built (task 6b-1), every Kythira boot image runs one init,
`kythira-metal-image` (`image_init.hpp`), which picks its steps by the
provisioning file's header. It speaks TPM 2.0 itself through
`/dev/tpmrm0` (`host_tpm.hpp`), since the image carries no tpm2-tools or
TSS: it extends PCR 15 with the file's SHA-256 before parsing it, prints
PCR 11 for the boot log, and reads the endorsement key by
`TPM2_CreatePrimary` with the TCG default ECC template (L-2), which a TPM
derives the same every time and which tpm2-tools' `tpm2_createek -G ecc`
gives too. The discovery image reads the machine from sysfs and procfs
(`hardware_inventory.hpp`; every drive is reported off the boot path,
since the image runs from memory), posts the report over HTTPS to the
file's `boot_url` checked against the CA built into the image
(`image_https.hpp`: an IP SAN for an address, a DNS SAN for a name),
retries a 503 or a failed connection five more times with a doubling
pause, and powers off whatever happened: the next netboot tries again. A
machine without a TPM reports no EK hash.

Released images name the cell, not a boot node (image-release-pipeline
task 11). The provisioning file's `boot_url` names one boot node, but a
service VM image built by the release pipeline bakes its boot URL in,
and one release serves every boot node of a cell. So the fleet
profile's `boot-url` must be the cell's boot name,
`https://boot.<cell>.<zone>/` (`releases/fleet_profile.py` refuses an
IP literal, a name not starting `boot.`, or one without a cell and a
zone label), and every boot node of the cell answers for it:

- each boot node's certificate (`KYTHIRA_METAL_TLS_CERT`) carries
  `DNS:boot.<cell>.<zone>` as a SAN beside its own address, issued by
  the CA the fleet profile's `boot-ca` names, because `image_https.hpp`
  checks a DNS SAN when the URL holds a name;
- the cell's resolver gives that name the boot nodes' addresses (any of
  them serves, since each serves from the same registry snapshot).

The limit that follows: a release is per fleet and its service VM image
per cell, so a fleet with more than one cell needs one service VM image
per cell, or the boot name moves into hull's frame (open question 5).

As built (task 6b-2), the provisioning file does not reach the image as
an iPXE initrd: systemd-stub (v255, and v258 still) installs the UKI's
embedded root as the Linux initrd and stops with `EFI_ALREADY_STARTED`
when the boot loader has installed one already, so the first boot of the
design's chain script never reached the kernel. It rides instead as a
systemd credential: the script fetches it as
`kythira.efi.extra.d/provisioning.cred` and chains the UKI as
`kythira.efi`, and the stub packs every `*.cred` beside the image into
the initramfs under `/.extra/credentials/` (measuring them into PCR 12,
which nothing pins). iPXE's virtual file system is flat, so the iPXE
build carries one patch (`images/ipxe/patches/`) that serves an image
named `<dir>/<file>` as a file in a directory and keeps it out of the
root listing and the magic initrd. That is also safer than an initrd: a
credential lands at a fixed path and cannot replace `/init`, and any
initrd a boot node's script adds makes the stub refuse to boot. The init
then extends PCR 15 with the file exactly as before.

The image itself (`images/uki/build.sh`, after antikythera's hull build)
is one signed UKI: the kernel of `images/kernel/` (`allnoconfig` plus
`metal.config`, every driver built in, no modules, lockdown in integrity
mode so the wipe image may still drive the disks, the RTC read at boot so
TLS can check dates, the kernel's own DHCP), an initramfs of `/init` and
its shared libraries, the CA, and `/etc/resolv.conf` pointing at
`/proc/net/pnp`, and the fixed command line `console=ttyS0,115200
panic=10 ip=dhcp`. Its PCR 11 is predicted at build time
(`images/uki/pcr11.py`, kept the same as hull's) and printed by the init.
The QEMU check (`discovery_boot_check.py`) boots it the way a machine
does: OVMF with Secure Boot keys enrolled, swtpm, the patched and signed
iPXE over TFTP, the chain script, provisioning and image over HTTPS, and
the report back; the EK hash reported equals `tpm2_createek -G ecc`'s
from the same TPM, and the image signed with a key the firmware lacks is
refused at `chain`.

As built (task 5b-2a), a boot node apart from the data layer reaches it
only through the boot uplink (`boot_uplink_wire.hpp`): mutual TLS to a
listener data members serve, which knows the caller by the SHA-256 of its
certificate's SubjectPublicKeyInfo (registered by `PutBootNode`) and never
by a name in it. Besides the snapshot and discovery reports the uplink
carries the boot agent's power steps (`GET .../boot/power-steps`) and its
reports on them (`POST .../boot/power`), each accepted only for a host of
the caller's, so the power drivers and their credentials stay on the
boot node (Requirement 15.2). A member that does not lead answers 307
naming the leader's uplink. The boot node seals each new snapshot to disk
as its last copy and serves it from start until the uplink answers again
(Requirement 14.5).

As built (task 5b-2b), the boot node runs dnsmasq as a supervised child:
the configuration is rewritten from each snapshot (the last copy too, so
proxyDHCP keeps answering while the data layer is away), and dnsmasq is
restarted only when the configuration's body changes, because dnsmasq
reads it only at start; a new registry entry that changes nothing dnsmasq
reads leaves it running. A child that exits is started again after a
delay that doubles up to 30 seconds, and the kernel stops it if the boot
node dies. With an S3 endpoint the boot surface's images come from the S3
image cache: each miss is a SigV4-signed GET as the boot node's own S3
identity, and the bytes are kept only once their SHA-256 matches the
image record, so S3 authenticates the boot node and the digest
authenticates the image. The fetch holds an image in memory (1 GiB at
most by default); a streamed fetch can replace it if role images grow.

As built (task 14-1), the gateway and front end also run apart from data
(Requirement 15.3). A node whose roles include neither `data` nor a Raft
group dials the same uplink as a boot node apart, with its own
certificate, and its admin API reads and proposes through a remote
registry (`registry_link.hpp`): `POST .../registry/propose` carries one
encoded registry command and answers its encoded result, so client tokens,
refusals and ids are exactly those beside data; `POST .../registry/read`
carries the applied index the caller holds and answers 204 when the
leader has applied nothing since, or the index and a snapshot. Each read
asks the leader, so a front end apart reads its own writes, and with no
data member reachable it answers nothing rather than a stale copy. A data
member serves these calls only to keys listed in
`KYTHIRA_METAL_FRONT_END_KEYS` (SHA-256 of each front end's
SubjectPublicKeyInfo), a static list because a front end may propose any
command; boot nodes keep their narrower calls. The snapshot per changed
read is the whole registry, which is small (hosts, images, boot nodes and
racks); a delta read can replace it if fleets grow past a few thousand
hosts.

As built (task 14-2), the layer migrations are moves of the roles, not of
state: the data layer holds the registry and never moves, and a member
restarted with a different `KYTHIRA_METAL_ROLES` keeps its Raft log. The
container scenario (`compose-layers.yml`) moves the gateway and front end
to a node apart and back by pointing clients at it before the members
restart without the API, and again before they stop it; it moves the boot
layer apart by restarting every member without the boot role before the
boot node apart starts, so that one boot node never runs in two places,
and hands hosts from one boot node to another with `UpdateHost
BootNode` before the first stops. A boot layer move happens while no
power step is in flight. Each simulated power action is logged, and the
scenario checks that across every process the count per host equals the
power steps the registry recorded as done, and that every rack a client
was answered for survives every move.

As built (task 14a-1), seeding an AZ from another is a move of the
registry group's members (Requirement 14.2). The seed's members create
the registry with `KYTHIRA_METAL_VOTERS` naming only themselves; the new
AZ's data members start with every member in `KYTHIRA_NODE_PEERS` and
open their replica as learners, empty, so they never campaign.
`AddRegistryMember` adds one as a learner and promotes it once it holds
every entry the leader has applied; `RemoveRegistryMember` takes a seed
member out, and a leader asked to remove itself first hands the lead to
the most caught-up other voter and answers 503, so the client's retry
reaches the new leader. Each call is judged against the current
configuration, so a retry after a timeout is safe, and each waits at most
20 seconds before asking for a retry. Changes are one member at a time
through Raft's own configuration changes, never a rewrite of the voter
list, so the quorum is never lost on the way. These calls are admin-only
and only a data member serves them; a front end apart refuses them.

### Enrollment

```
host                              boot node                 data layer
 │ discovery report (EK hash) ───►│──────────────────────────►│ match registration
 │◄── role image + provisioning ──│◄── script, expected PCRs ─│
 │ create AK in TPM               │                           │
 │ EK cert/pub, AK pub ──────────►│──────────────────────────►│ MakeCredential(EK, AK name)
 │◄── credential blob ────────────│◄──────────────────────────│
 │ ActivateCredential, quote(PCRs, nonce), CSR ──────────────►│ check secret, quote vs expected
 │◄── certificate (host_id, server_id), 7 days ───────────────│ CA issues
```

Credential activation proves the attestation key lives in the TPM whose
endorsement key the operator registered; the quote proves the image and
provisioning file that booted. Expected PCR values are recorded per
image when the image is published (the build computes PCR 11 for a UKI
with `systemd-measure`; PCRs 0, 2 and 7 are learned at the host's first
attested boot and pinned from then on, since they depend on firmware).
Renewal repeats the quote over mTLS every few days, so a host whose
firmware or image changed without the registry knowing loses its
credentials within a week and is cordoned at once (Requirement 9.2).

Hosts with no TPM are a home-lab concession: an operator-opened, one-use
window bound to a MAC address, with an optional console fingerprint
check. They can run `khold` and `s3_storage`, never `vm_host`.

For an antikythera host, helm is the enrolling party (its secure element
is the TPM on the control slot, backplane Requirement 3.2) and hull
takes its server ID from the provisioning file; the antikythera
`server-provisioning` spec covers that side.

An antikythera host with no supported helm card runs helm in KVM guests
on the host (antikythera `helm-kvm-guests`), so the host is inside
helm's trusted computing base and a card host's guarantee, that a
compromised host cannot reach helm's keys, does not hold. Requirement
6.7-6.9 make that visible instead of refusing such hosts:

| Custody reported | How it enrolls | `trust` | Eligible by default |
| --- | --- | --- | --- |
| card or backplane (no `key_custody`) | TPM quote | `tpm` | everything |
| `tpm` (host TPM through hull's proxy) | TPM quote | `hosted_tpm` | `vm_host`, `khold`, `s3_storage` |
| `software` | enrollment window | `hosted_software` | only where the operator allows it per host |

The `hosted_tpm` quote covers PCRs 0-7 (firmware), 11 (the hull UKI), 13
(the helm guest image) and 15 (the provisioning file); the data layer
learns 0-7 at first boot as for any host and pins 11 and 13 from the
image catalog. A `hosted_software` host enrolls through
`POST /v1/enroll/window` (`{host_id, csr}` from the window's MAC, answered
as `/v1/enroll/finish` is) and renews with
`POST /v1/enroll/renew/window` over mTLS; neither takes a quote. A
placement requirement `trust: tpm` on an instance type, tenant or volume
class keeps work off both hosted levels (Requirement 6.9).

As built (task 21a), the host record keeps the custody (`KeyCustody`:
`none`, `tpm` or `software`, only on an antikythera host and fixed once it
enrolls, as the rest of the identity is) and the trust its enrollment
earned (`Trust`, set on `enrolling` to `checking`, cleared when the
certificate is revoked). Until the helm driver (task 16) carries helm's
hardware identity, the operator records the custody with `RegisterHost`
or `UpdateHost`. A `tpm` custody's policy pins PCRs 0-7 at the first
attested boot and expects PCR 13 from the image record, so a `vm_host`
image without `Pcr13` cannot enroll such a host. A `software` custody is
the one antikythera case `OpenEnrollmentWindow` accepts, and a TPM
enrollment begun for it fails the host. `AllowHostedSoftware` is the
operator's per-host flag. The service link's host view carries both, and
`service_host_view::eligible(requires_tpm)` is the placement rule EC2 and
khold apply (task 21c). The window endpoints are task 21b.

As built (task 21b), `accept_window_enroll` serves
`POST /v1/enroll/window` with the body `{host_id, mac, csr}`; the boot
surface and the uplink relay it as step `window`, as they relay `begin`
and `finish`. The data layer refuses unless the window is open, the MAC
is one of the host's registered MACs, and the host's role image is up
(`booting` or `enrolling`). It then checks the CSR names the host, moves
the host to `enrolling` if it is not there yet, issues, and moves it to
`checking` with the serial and no attestation key. The state machine
then sets the trust (`window`, or `hosted_software` for software
custody) and clears the window, so one window gives one certificate.
Renewal is served where the TPM renewal is, on the data members' uplink
listener (task 8b-3), at `/kythira-metal/v1/host/renew/window` rather
than the `/v1/enroll/renew/window` this section first named. It takes
`{csr}` and accepts it only from a `window` or `hosted_software` host's
current certificate, for the same key (Requirement 6.8): the SHA-256 of
the CSR's SubjectPublicKeyInfo must equal the presented certificate's.
The trust stays what it was. A TPM-enrolled host is refused there and
renews with a quote.

A MAC is easy to claim on the boot network, so a window confirms the
key by default (Requirement 6.2). `OpenEnrollmentWindow` takes
`ConfirmFingerprint`, which is on unless the operator sets it to false.
Such a window answers a host's first `POST /v1/enroll/window` with 409
`awaiting_confirmation` and the key's fingerprint: SHA-256 of its
SubjectPublicKeyInfo, as 64 lower-case hex digits (`key_fingerprint`).
The host shows that fingerprint on its console and tries again. The
operator reads it there and calls `ConfirmEnrollmentWindow` (`HostId`,
`Fingerprint`; read-write role). After that the window enrolls that key
and refuses any other with 403. `DescribeHosts` shows
`EnrollmentWindowConfirmFingerprint` and the confirmed
`EnrollmentWindowFingerprint`. Opening a window again clears the
confirmed fingerprint, and so does enrollment. Confirming needs an open
window that asked for confirmation. The host record keeps the flag and
the fingerprint (snapshot version 14). An open-window command written
before the flag existed decodes with the flag off, as it was applied.
No role image sends a window enrollment yet: the image's init enrolls
with its TPM only.

As built (task 7a), a role image enrolls in raw TPM commands
(`host_attestation.hpp`), as the discovery image reads its EK, so the
image carries no TSS:

- The AK and the TLS key are **primary keys of the owner hierarchy**,
  made by `TPM2_CreatePrimary` with the attributes above and 32 random
  bytes as the template's `unique` value. A primary key is derived from
  the hierarchy's seed and its template, so the same `unique` makes the
  same key again in any later process. The init writes the two values
  beside the certificate (`/run/kythira/ak.unique`, `tls.unique`, mode
  0600, tmpfs), and whatever uses the TLS key or renews with the AK
  makes it again from them: no persistent handle, no NV writes, and no
  key file worth stealing, since the key needs the TPM's owner seed. A
  new boot (or a reprovision, which clears the owner hierarchy) makes
  new ones.
- `TPM2_ActivateCredential` authorizes the EK with a policy session that
  `TPM2_PolicySecret(TPM_RH_ENDORSEMENT)` satisfies, as the default EK
  policy asks; the AK takes the empty password.
- The CSR is built by OpenSSL around the TLS key's public area and
  signed by `TPM2_Sign` over its body's SHA-256 (ECDSA, the null hash
  ticket an unrestricted key accepts); it is verified before it is sent.
- A command the TPM answers `TPM_RC_RETRY` (swtpm does, for ECC
  decryption) is sent again (`retrying`).
- Begin and finish go through the boot node with the discovery report's
  back-off (2, 4, 8 ... s): no answer, a 5xx, or a finish whose session
  is gone (409) begins again with the same keys; any other refusal ends
  the boot, and the next netboot tries again.

As built (task 7b-2a), the service a role image runs signs its TLS
handshakes with that TPM-held key without knowing it is in a TPM:

- Every Kythira node reads its TLS identity from files
  (`KYTHIRA_NODE_TLS_CERT`, `_KEY`, `_CA`) through OpenSSL, so the image
  brings an **OpenSSL 3 provider**, `kythira-metal-tpm.so`, instead of
  changing any node. The init writes `tls.key`, a PEM block labelled
  `KYTHIRA METAL TPM KEY` whose body is the TLS key's 32 `unique` bytes,
  `node.pem` (the certificate, then the chain) and `openssl.cnf`, which
  activates the default provider and this one with the TPM as its `tpm`
  setting, and starts the service with `OPENSSL_CONF` and
  `KYTHIRA_NODE_TLS_*` pointing at them. The chain the data layer
  returned is the CA bundle peers are checked against.
- The provider's decoder claims only that PEM label (every other input is
  left to the default provider) and makes the key again with
  `TPM2_CreatePrimary`, once per `unique` value, keeping it loaded for the
  process. Its key manager answers the group, sizes and public point, and
  exports the public half only when nothing private is asked for: OpenSSL
  3.0 first tries to sign with the default provider's ECDSA after exporting
  a key to it, and a public-only copy there would fail; refused, it fetches
  this provider's ECDSA, which hashes through a child library context and
  signs by `TPM2_Sign`. A digest longer than 32 bytes (TLS 1.2 may pair
  SHA-384 with P-256) is cut to its leftmost 256 bits, which is what ECDSA
  on P-256 signs anyway.
- The module carries its own libcrypto when built against a static one,
  kept private with `--exclude-libs` and `-Bsymbolic`, so the node's
  libcrypto, of whatever 3.x version, is never interposed.
- `SSL_CTX_use_PrivateKey_file` and `PEM_read_bio_PrivateKey`, which the
  nodes use, decode from the file directly. OpenSSL 3.0's file store
  (`openssl pkey -in`, `s_server -key`) hands decoders a buffering BIO
  that has lost what an earlier decoder read with `BIO_gets`, so the
  command-line tools may not read a key file; nothing in Kythira uses the
  store.

As built (task 7b-2b), the host image is the same UKI build with a
service in it (`images/uki/build.sh --image host`): the node binary at
`/usr/libexec/kythira/service`, the provider at
`/usr/lib/kythira/kythira-metal-tpm.so`, `mke2fs` (the one other program,
run by the init with fixed arguments and never by anything else) and the
image's `/etc/kythira/service.env`. Before it starts the service the init
readies the data drives of a storage role:

- every block drive is a data drive (the machine netboots), ordered by
  serial so drive N is the same drive at every boot;
- a drive without ext4's magic is formatted (ext4, label
  `kythira-data`, no reserved blocks, lazy table initialization, no
  discard); one with it is kept, so an image upgrade with the same role
  keeps its data (Requirement 7.3) while a role change meets drives the
  wipe left blank (7.2). A file system that will not mount stops the boot
  instead of being formatted again;
- each is mounted nosuid, nodev, noexec at `/var/lib/kythira/drive<N>`.

The service's environment is `service.env` (per image, measured into PCR
11 with the rest of the UKI: controller keys, ports, peers by name) under
what the init knows of the host, which wins: `KYTHIRA_NODE_ID` (the host
id, which khold takes as its server id), `KYTHIRA_NODE_DATA_DIR` (drive
0), `KYTHIRA_KHOLD_DRIVES` (every drive), S3's `KYTHIRA_S3_*` names for
the same, and the TLS identity of task 7b-2a. The kernel gained ext4 and
IPv6 (nodes listen on `::`).

### Enrollment wire format

Task 8 fixed the formats so that a Kythira host image, a real TPM driven by
tpm2-tools and antikythera's helm (whose secure element emulates them) all
speak the same thing. Every binary field is a TPM 2.0 structure as the TPM
emits it, base64-encoded in JSON (`services/metal/include/kythira/metal/
enrollment_json.hpp` has the field list):

| Step | Host sends | Data layer answers |
|---|---|---|
| `POST /v1/enroll/begin` | `host_id`, EK and AK as `TPM2B_PUBLIC` | `TPM2B_ID_OBJECT` and `TPM2B_ENCRYPTED_SECRET` (MakeCredential for the AK's name), a 32-byte nonce, the SHA-256 PCR selection, `expires_in` (600 s) |
| `POST /v1/enroll/finish` | the 32-byte credential from ActivateCredential, the quote (`TPMS_ATTEST` + `TPMT_SIGNATURE`) with the nonce, the selected PCR values, the TLS key (`TPM2B_PUBLIC`), the AK's certify of it, a PEM CSR signed by it | certificate and chain (PEM), `not_after`; or `{"error", "message"}` |
| `POST /v1/enroll/renew/begin`, `/renew/finish` (mTLS) | as above without the EK, AK and credential; the AK recorded at enrollment signs | as above |

An S3 service VM sends the same requests with `"service": "s3_storage"`
(task 19b); any other service is refused.

Decisions taken while building it:

- The EK hash the operator registers is SHA-256 of the EK's `TPMT_PUBLIC`
  (its name digest under the default SHA-256 templates). EK certificate
  chains are not checked: the operator's registration is the trust anchor.
- The committed session holds SHA-256 of the credential, never the
  credential, so the Raft log holds nothing that answers the challenge.
- The AK must be a restricted signing key fixed to its TPM; the TLS key an
  unrestricted signing key fixed to its TPM. Binding the CSR to the TPM is
  the AK's `TPM2_Certify` of the TLS key, whose name must match and whose
  public key must be the CSR's. The certify carries no nonce: the quote
  gives freshness, and only the AK proven in this session may certify, so a
  renewal can keep its TLS key.
- The CSR subject must be exactly `CN=kythira-metal-host-<host_id>`; the
  certificate adds URI SANs `urn:kythira:metal:host:<host_id>` and, for an
  antikythera host, `urn:antikythera:server:<host_id>`, with server and
  client auth, valid 7 days. Hosts renew once a third of the lifetime is
  left, as antikythera's roles do.
- Only the SHA-256 PCR bank is accepted. PCR 15 is expected to be one extend
  of a reset PCR with the SHA-256 of the provisioning file served.
- A genuine quote with unexpected values fails with every mismatched PCR
  listed (Requirement 6.6); at renewal the caller cordons (Requirement 9.2).

As served (task 8b-1, `enrollment_service.hpp`):

- Begin is the host's own move from `booting` to `enrolling`; the session
  is committed (`begin_enrollment_command`) before the challenge goes
  back, so whichever data member answers the finish, after a leader
  change included, checks the same one. One session per host: a new
  begin replaces it, and any transition or a renewal's new certificate
  clears it.
- The policy is read from the registry at both steps: PCR 11 from the
  host's image record, the firmware PCRs it pinned (pinning the rest at
  this boot), and PCR 15 from the provisioning file its boot node
  rendered for this boot (`provisioning_pcr_for`).
- The certificate is issued before the transition commits. A finish
  answered but not recorded leaves the host a certificate whose serial
  no record names, which every later check refuses; it finishes again.
- A refusal that is not a genuine mismatch (wrong credential, expired
  session, a stale nonce, a bad CSR) moves nothing: the host may finish
  again within the session or begin again.
- The attestation key proven at enrollment is kept on the host record
  and cleared with the certificate on `wiping` or `lost`; renewal is
  signed by it, under the host's current certificate only.
- So is the issuer of the certificate (task 14a-2a): the SHA-256 of the
  issuing CA's `SubjectPublicKeyInfo`, the same digest a listener pins a
  key by. `VerifyRegionCutover` (admin only) compares every host that is
  not retired or lost against a region CA's digest: a host not enrolled,
  one enrolled before issuers were recorded, and one holding another
  CA's certificate are listed with the reason, and `Ready` is true only
  when none is. A host moves to the region's CA by renewing once the
  region's data members issue with its key; nothing else changes.

As built (task 14a-2b), the whole sequence runs in containers
(`compose-region.yml`): a seed AZ's three data members, a region's
three waiting as learners, and the region's boot node apart, with every
message between the AZs on one network the scenario cuts by detaching
the seed's members. Each AZ's members issue host certificates with their
own CA and accept both for self-checks, so the hosts enroll with the
seed's CA while it leads and renew onto the region's once a region
member does. The link is cut while the hosts boot (the seed holds every
voter), with four voters (the seed keeps its majority), with five (the
region has it, and the seed takes no write), while the hosts renew, and
for good once `VerifyRegionCutover` is ready; then the region provisions
and reprovisions on its own. A simulated host a member's fleet never saw
is taken as running when it is due to renew, since another process
powered it.

### Admin API framing

The API (Requirement 2) is Kythira's own, framed as AWS JSON 1.1 so any
SigV4 client and SDK can call it: `POST /`, `Content-Type:
application/x-amz-json-1.1`, `X-Amz-Target: KythiraMetal_20261127.<Op>`,
signed for the service `metal`. Errors are `{"__type", "message"}`.
Host operations authorize `metal:<Op>` on
`arn:<partition>:metal:<region>:<account>:host/<host_id>`; the rest on
`*`. `ProvisionHost`, `ReprovisionHost`, `DrainHost` and
`DeprovisionHost` commit a goal on the host record and answer at once;
the workflow engine drives the host to it and clears it on arrival.
`CordonHost`, `UncordonHost`, `DeclareHostLost` and `RetireHost` are
single transitions. BMC credentials are sealed with KMS `Encrypt` under
the encryption context `kythira:metal:purpose=bmc-credentials`, as the
calling operator through the service `metal`, before the registration is
proposed.

As built (task 4b), the registry's leader serves the API. A member that
does not lead answers `307` with `{"__type": "NotLeaderException",
"Leader", "LeaderEndpoint"}` and the leader's URL in `Location`; the
`kythira-metal` CLI follows it, signing the request again for the
leader's host, since the signature covers `Host`. Reads run on a leader
that has applied an entry of its own term, so no answer misses a write a
previous leader acknowledged.

### Power drivers run on the boot node

BMCs sit on the LAN, so the drivers run where the boot layer runs. The
data layer's workflow commits "power cycle host 7 for step N", the boot
node assigned to host 7 performs it, reads the power state back and
reports. A step that already reports done is not repeated after a leader
change. `redfish` uses HTTPS with the BMC's certificate pinned at
registration (most BMCs ship self-signed ones); `ipmi` runs `ipmitool
-I lanplus -C 17` as a child; `helm` sends the host power record on the
host's own management link (the boot node asks the EC2 fleet layer to
send it); `manual` turns the step into an operator task.

As built (task 10a, `redfish_driver.hpp`): the driver finds the BMC's one
system in `/redfish/v1/Systems` (a collection of several is a chassis
manager a host record cannot name, and is refused), reads `PowerState`
(`PoweringOn` counts as on and `PoweringOff` as off, since the engine
reads again before it acts), resets through the system's own
`#ComputerSystem.Reset` target with only the types the BMC lists (a
cycle is `PowerCycle`, else `ForceRestart`), and sets the next boot with
a one-time `Boot` override (UEFI `Pxe`, or `Hdd`). The inventory is
`SerialNumber`, an enabled `TPM2_*` trusted module and the SecureBoot
resource's `SecureBootEnable`, each only where the BMC shows it. A
refusal is the step's error with the BMC's own message. The boot node
unseals the login with KMS `Decrypt` under the BMC context.

As built (task 10d, `bmc_drivers.hpp` and `cmd/metal_node/bmc_https.hpp`):
the boot node builds a host's `redfish` or `ipmi` driver the first time
the boot agent asks for it, unsealing the login then as the principal
`KYTHIRA_METAL_BMC_UNSEAL_ARN` names (the KMS key policy grants it
`Decrypt`), and keeps it until the host's power settings change, so a
login is unsealed once per setting. A login that does not unseal, a boot
node with no KMS, or an address that is not a BMC's is a driver whose
every call fails with that reason, built again on the next pass so a KMS
that was briefly away does not stick. The Redfish transport opens one
TLS connection per exchange, trusts no CA and checks no name, and after
the handshake compares the SHA-256 of the leaf's DER with the pin in
constant time; another certificate gets no request at all, the login
least of all, and the step fails saying the certificate is not the
pinned one. A renewed or replaced BMC certificate is pinned again with
`UpdateHost`. Requests carry HTTP Basic; the whole exchange runs under a
20-second deadline.

As built (task 16c, `helm_driver.hpp`): the boot node does not reach the
fleet layer itself, and nothing in metal signs. The `helm` driver posts
to the EC2 module's helm relay (`KYTHIRA_METAL_HELM_RELAY`, EC2
`ec2_helm_relay.hpp`), whose server group records a `host_power` order
in the server's outbox; its leader signs it and the fleet sends it in
order with the server's other commands. Each order's origin is
`metal:host:<id>:step:<seq>:<action>`, so a call repeated after a lost
answer records nothing new, and an order helm answered with anything but
`ok` (a BlueField card's `use_redfish_driver`, `conflict` while VMs run)
fails the step with that answer. Metal never forces an order: it powers
a host down only once it is drained. `read_state` is helm's link (up
means on), which a card host's helm outlives; the engine then cycles,
and helm boots a host that is not running when told to cycle it. A
`kvm` host's helm runs inside the host, so with its link down `on`
fails and names the BMC driver. Released drives are sanitized the same
way, with one `SERVICE_VM` sanitize per service VM holding one, finished
on hull's `drive_sanitized` results (`helm_drive_sanitizer`, ticked by
the leader's `sanitize_agent`). What helm reports of the host (task
16c-2) comes back the same way: the leader's `helm_report_agent` reads
each antikythera host's relay status at most once a minute and records
helm's profile, key custody, service VM count, socket split and service
VM states on the host when they change, and `helm_faults` names where
they disagree with the record.

As built (task 10c): for a `manual` host the boot node acts on nothing.
It marks the power step started with the operator's task ("power on host
7, or power cycle it if it is on, and choose network boot; then run
ConfirmPowerTask"), which `DescribeHosts` shows as `PowerTask` with the
step's `Seq`. `ConfirmPowerTask` (`HostId`, optional `Seq`) finishes it
as the operator. It is refused for a host whose driver powers it, for a
task the boot node has not posted, and for a stale step. The step has no
deadline unless `manual_deadline_ms` is set.

As built (task 10b, `ipmi_driver.hpp`): each call runs `ipmitool -I
lanplus -C 17 -H <host> [-p <port>] -U <user> -E -N 2 -R 1` once, with no
shell, the password only in the child's `IPMI_PASSWORD` and an
environment holding nothing else of the boot node's. Cipher suite 17 is
always asked for, so suite 0 is never used. Power state is `chassis
power status`; the actions are `chassis power on|off|cycle` and
`chassis bootdev pxe|disk options=efiboot`, judged by the exit status. A
child still running at the 20-second deadline is killed and the step
fails. An address that is not a host name or address with an optional
port is refused before anything runs.

### Drains ask the owning service

Metal never moves data. It cordons, asks, and polls:

| Role | Ask | Done when |
|---|---|---|
| `vm_host` | EC2: exclude from placement; scheduled events with a deadline; volume live moves for hold/khold replicas on the host; stop remaining instances at the deadline | EC2 reports no instance, reservation or replica on the server |
| `khold` | khold `evacuate` | khold reports the node holds no replica |
| `s3_storage` | S3 re-places the host's blobs | S3 reports every object at its replica count without the host |
| diskless `vm_host` | as `vm_host`, no local data | no instance |
| storage `vm_host` with a service layout | as `vm_host`, plus khold `evacuate` for its khold service VM and S3 re-placement for its S3 service VM, all at once | EC2, khold and S3 all report the host empty |

The refusal of Requirement 10.5 is the owning service's own answer to
"can you lose this node now?", so metal holds no model of replica
placement.

As built (task 11, `service_link.hpp`): every owning service answers
three idempotent calls, `join`, `refresh` and `drain`, each `done`,
`pending` or `refused`, and the leader's `service_agent` repeats them each
pass. A service in another process is reached with one JSON `POST
/kythira-metal/v1/host` over mutual TLS naming the call, the service and
the host's view (state, class, role, kind, rack, spine, power domain,
service VMs, `mixed`, certificate serial) and, for a drain, `Force` and
EC2's deadline. A drain step has no deadline of its own: the data decides
how long it takes, and a refusal fails it at once.

### Checks before service

A host in `checking` finishes its checks step with one self-check report
(Requirement 7.1): memory, CPUs, every drive's serial, health and IOMMU
group (and whether it is alone there), every link's speed and whether it
carries storage traffic (ports by interface name, a service layout's
network functions by the name the layout gives them), the IOMMU and
Secure Boot states, and the topology a storage `vm_host` reports for the
socket split. Every registry member judges it with the same pure function
of the report, the role and the layout, and the step fails with every
check missed, one per line, so the operator fixes them all at once.

| Role | Minimums |
|---|---|
| `khold` | a 25 GbE storage link |
| `s3_storage` | a storage link at the 1 GbE floor |
| `vm_host` | IOMMU on, Secure Boot on; two CPUs and 4 GiB kept for helm and the boards |
| each service VM | its drives present, healthy and alone in their IOMMU groups; its network function present at its service's link minimum (khold 25 GbE, S3 1 GbE); its CPUs and memory within what helm leaves |

Every role also needs every drive it reports healthy. A checks step takes
no bare pass or fail: only a report finishes it, and the registry keeps
the last report on the host record.

As built (task 9a, `host_checks.hpp`): the report, the minimums and the
evaluation, `report_checks_command`, registry snapshot version 6, and the
simulated hosts' reports.

As built (task 9b-1, `host_checks_wire.hpp`): the host posts
`{"Report", "Certificate", "Signature"}` to its boot node's
`POST /v1/checks`: the report's JSON as base64, its certificate, and a
SHA-256 signature by its TLS key (the TPM key enrollment certified) over
the report's exact bytes, so there is no canonical form to agree on. The
boot node relays the body unchanged (over the uplink as
`POST /kythira-metal/v1/boot/checks`), and the data layer takes it only
when the certificate chains to the hosts' CA (`KYTHIRA_METAL_HOST_CA`),
is a client certificate in its validity period, is exactly
`CN=kythira-metal-host-<id>` for the host the report names, carries the
serial on the host's record, and the signature verifies. A boot node can
relay only its own hosts' reports, and can neither make nor change one.
The answer is the step's outcome (`done` or `failed`, with the list).

As built (task 9b-2): `UpdateHost`'s `StorageLinkMbps` is the override
of Requirement 7.2, a storage link minimum for one host from the 1 GbE
floor up, in place of its role's and its service VMs' (0 returns to
them); it applies from the host's next checks. `DescribeHosts` shows it
and the host's last report under `Checks`. Registry snapshot version 7
keeps the override.

As built (task 7b-1, `image_checks.hpp` and the image's init): once a
role image has enrolled it checks itself before it starts its service,
and a host whose checks are not taken does not start it. The report is
read from sysfs and the drives:

- Memory and CPUs as the discovery report reads them.
- Each data drive's health: an NVMe controller's SMART / Health log
  (log 0x02, healthy with no critical warning and the available spare at
  or above its threshold), a SATA drive's SMART RETURN STATUS (sent with
  `CK_COND`, so the registers come back in the ATA status return sense
  descriptor; healthy unless they read "threshold exceeded"). A drive no
  health command reaches is reported unhealthy, for the role's checks
  to judge. Namespaces of one controller are reported once.
- Each drive's IOMMU group, the nearest ancestor of its device in sysfs
  that has one, and whether the group holds only it and bridges.
- Each physical NIC's negotiated speed. Every NIC with a link is counted
  as a storage link: the image has one network, the one it booted over.
- An IOMMU is on when any IOMMU group exists, and Secure Boot when the
  `SecureBoot` EFI variable says so (the kernel gains `CONFIG_EFIVAR_FS`
  and the init mounts efivarfs read only to read it).
- The topology: NUMA nodes with their CPUs and memory (one node with
  every online CPU when sysfs lists none), each core's threads, each
  drive's node, and strict invalidation when every IOMMU group's `type`
  is `DMA` rather than the lazy `DMA-FQ`.

The report is signed by `TPM2_Sign` with the TLS key, made again from
its saved `unique` value. A report names its checks step, which begins
only after enrollment, when the provisioning file has long been
written, so the image signs a report for step 0 first. The data layer,
having verified the signature (so only the host learns this), answers a
report for a step that is not current with 409 and `CurrentSeq`, the
current one. The image then signs again for that step. A report stays
bound to its step, so an old one cannot pass a later boot's checks. A
409 without a step (the step has not begun), no answer or a 5xx is tried
again after 2, 4, 8 ... seconds, up to ten times; any other refusal is
final.

### Wipe order

Credentials go first: the certificate is revoked before the wipe image
boots, so a host that stops halfway can never rejoin with its old
identity. The wipe image authenticates with a one-use wipe token from the
provisioning file instead. On each data drive it destroys the key
material first (the data is encrypted at rest, so this alone makes it
unreadable), then runs NVMe Sanitize with crypto erase (block erase if
not supported, ATA Secure Erase on SATA), reads the sanitize log back,
and reports per drive. Then it clears the TPM owner hierarchy and powers
off. On an antikythera host helm does the equivalent for its secure
element and its storage roles (`server-provisioning`).

As built (task 12a, `wipe_report.hpp` and the registry): the move into
`wiping` (and into `lost`) moves the host's certificate serial onto its
`revoked_serials` in the same entry, so nothing after it sees a current
certificate: renewal, the self-check's serial match and every mutual-TLS
call name the current serial, which is now none. The tombstone keeps the
list, so the CA's revocation list is the union over hosts. The move into
`wiping` must carry a 32-byte token, which the leader draws from
OpenSSL's CSPRNG because applying draws nothing; the registry keeps it
until a report uses it or the host leaves `wiping`, and the wipe boot's
provisioning file carries it as `wipe_token`. The report is matched in
constant time; a missing, wrong or spent token is refused (403), and a
boot node cannot finish a wipe step without one. A drive whose sanitize
did not complete is listed for physical destruction and the host still
retires; a report without the TPM cleared fails the step, and a retry
draws a new token. `RetireHost` on a lost host records that its media
were not wiped, and `DescribeHosts` shows `MediaWiped` for every retired
host.

As built (task 12b, `wipe_wire.hpp`): the wipe image posts its report
as JSON to its boot node's `POST /v1/wipe` (`HostId`, `Seq`, `Token` as
64 hex digits, `TpmCleared`, and per drive `Serial`, `KeyDestroyed`,
`Method`, `Sanitized` and an optional `Detail`; at most 256 KiB, no
unknown fields). The boot node relays it unchanged, to the registry
beside the data layer or over the uplink's `/kythira-metal/v1/boot/wipe`,
where the data layer takes it only for the calling boot node's hosts.
The report is not signed, since the certificate is already revoked; the
token is what makes it the host's. A wrong or spent token is 403, a step
the host is not on 409, and an unreachable data layer 503, which the
wipe image retries.

As built (task 12c, `image_wipe.hpp` and the image's init): a role
provisioning file with a `wipe_token` is a wipe boot, and carries the
step's sequence number as `wipe_step` (the boot node writes it only while
that wipe step is the one in force). The init then wipes instead of
enrolling, in this order:

- Each drive `/sys/block` lists (`block_drives`), by what reaches it.
  An NVMe namespace's controller (found through the `device` link) gets
  Identify Controller and then Sanitize: crypto erase where `SANICAP`
  offers it, block erase otherwise, with no-deallocate off; the sanitize
  status log (log 0x81) is read every 10 s for up to a day. Only a
  completed crypto erase reports `KeyDestroyed`, since that is the one
  method that destroys the media key; block erase reports the data
  overwritten but not a key gone. A second namespace of a controller
  already sanitized is not sanitized again (serials are deduplicated).
  A SATA drive gets ATA Secure Erase over SG_IO's ATA PASS-THROUGH(16)
  in hdparm's order: IDENTIFY, SECURITY SET PASSWORD (a random user
  password), ERASE PREPARE, ERASE UNIT (enhanced where offered, with a
  timeout from the drive's own estimate and at least an hour), then
  IDENTIFY again, which must show security off. A frozen drive, one
  that already has a password, or one that still reports security on is
  reported unsanitized with the reason; such a drive is listed for
  destruction by the data layer, as task 12a does. A drive with no
  serial is reported as `device-<name>`.
- The TPM is cleared with `TPM2_Clear(TPM_RH_LOCKOUT)` under the empty
  lockout password a host left as shipped has. This gives the owner
  hierarchy a new seed, so the AK and TLS keys of task 7a and anything
  sealed under the owner hierarchy are gone; the endorsement seed, and
  so the EK the operator registered, is kept, as `TPM2_Clear` always
  keeps it, and the machine is still known by it if it is ever
  enrolled again. A TPM the clear fails on is reported as not cleared,
  which fails the step (task 12a), and a retry boots the wipe again.
- The report is posted as task 12b describes, again after 2, 4, 8 ...
  s on no answer or a 5xx; a 4xx is final. A resend after a lost answer
  finds the step done and is answered as done. The init then powers off.

Against scripted drives the unit tests cover each NVMe and ATA path and
each way it stops short; the report is taken by the data layer's own
`accept_wipe` with the token the registry drew; and against swtpm the
clear makes different owner keys from the same `unique` while the EK
stays the same (`metal_wipe_image_test`). QEMU's emulated NVMe has no
Sanitize, so the end-to-end boot of a wipe (task 15) reports that drive
unsanitized.

As built (task 15a-2, `tests/tools/lifecycle_boot_check.py`): one
`metal_node` runs every layer with TLS and a host CA, its boot surface on
the address QEMU's user network gives the host (10.0.2.2), and one
signed UKI is its discovery image, the khold role image and its wipe
image. A Secure Boot OVMF VM with swtpm, an NVMe drive and a 25 Gb/s
virtio NIC boots it as a `manual` host, the harness doing what each
power task asks and confirming it, and a mutual-TLS stub answers khold's
metal link. The machine is listed as unclaimed by its discovery boot,
registered from that report, provisioned (a discovery boot, then the
role image, which enrolls, posts its signed checks and powers off, the
host joined to khold and `in_service`), then deprovisioned: drained,
revoked, booted to wipe, and `retired` with its report. QEMU's NVMe has
no Sanitize, so that drive is listed for destruction; the TPM is
cleared. Its first run found that the image could not read the
SecureBoot variable (task 7b-1 now mounts efivarfs). User networking
stands in for the design's bridge and dnsmasq there.

As built (task 15b), `tests/tools/network_boot_check.py` boots on the
design's network instead. As root it makes a network namespace of its
own holding a bridge, one tap per machine, and a router namespace (joined
by a veth) whose dnsmasq gives addresses and nothing else. The boot node
is `metal_node` with `KYTHIRA_METAL_DNSMASQ` on the bridge: its child
offers no address, only proxyDHCP and the iPXE binary over TFTP
(Requirements 4.1, 4.2). A storage `khold` host and a diskless `vm_host`
with an Intel IOMMU and no drive boot there at once and go from discovery
to retirement; the diskless one joins and drains EC2 (16.6) and its wipe
clears the TPM only. Two things the run showed: a `vm_host`'s self-checks
need the IOMMU on, so `metal.config` now sets
`CONFIG_INTEL_IOMMU_DEFAULT_ON` (AMD's IOMMU is on by default already);
and dnsmasq run as root drops to its own user before it serves TFTP, so
the directories above `<data>/tftp` must let that user through. The
storage `vm_host` with service VMs (task 15c) waits for hull task 12, the
helm driver (task 16) and khold's evacuate.

### Reprovisioning and role changes

As built (task 13, the registry, `workflow.hpp` and `service_link.hpp`):
`ReprovisionHost` without a `Role` keeps the role and upgrades the image
(`ImageId`, committed first). Its drain drains EC2 on a `vm_host`
(Requirement 12.1) and asks khold and S3, bare metal or in a service VM,
`absence`, the reboot check a layout change uses (12.3): the data drives
stay, the host never enters `wiping`, and a service that cannot spare
the host fails the step in `draining` with its reason.

With `Role` (and `Kind`, which follows from the role unless named, an
`ImageId` for the new role when the host has an image, and for a
`vm_host` an optional `Layout`) the goal carries a **role change**,
judged as the record the host would boot with and kept on the host as
`pending_role`, shown by `DescribeHosts` as `PendingRole`. Every owning
service drains (12.2, 12.4); from `drained` the host goes through
`wiping`, the wipe of a retirement with its certificate revoked first,
and from `wiping` to `booting`, the one edge task 13 adds, which applies
the role, kind, image and layout. The host keeps its id and its EK
identity and enrolls again for a new certificate. A role change boots
only over drives the wipe sanitized: a drive left unsanitized fails the
step (a retirement would list it for destruction), and the operator
replaces it and asks again with the same role change, which wipes again
under a new token. Once the host is wiping for its new role there is no
way back: the goal stays that role change or becomes `retired`. A role
change after enrollment is never `UpdateHost`'s: it is refused there,
before the drain as well as after, since that path booted the new role
on the old role's data. The move between a bare-metal `khold` or
`s3_storage` host and a `vm_host` running the same service in a service
VM (12.4, task 20) is a role change like any other.

### State and layout

| Prefix | Contents | Group |
|---|---|---|
| `h/<host_id>` | host record (with its rack and service layout), workflow step, event history | hash of `host_id` |
| `r/<rack_id>` | rack: name, network spine, power domain | catalog |
| `i/<image_id>` | image: role, S3 location, digest, expected PCR 11 | catalog |
| `b/<boot_node_id>` | boot node identity, assigned hosts, last seen | catalog |
| `u/<mac>` | unclaimed discovery reports, expiring after 7 days | catalog |

As built (task 2), the four prefixes are the sections of one registry
group's state (`registry.hpp`), which moves as one byte buffer: a few KB
per host and a few thousand hosts per AZ fit one group easily, and one
group keeps registration (the `host_id` allocator and the identity
uniqueness check) a single command. The hash split above is the layout
to move to if one group ever stops sufficing; nothing outside the
registry depends on which group holds a host.

A boot node holds a stream of its assigned hosts' scripts and settings
and keeps the last committed copy on its own disk, encrypted, for
Requirement 14.5.

## Failure handling

| Failure | Effect |
|---|---|
| Boot node down | hosts in service keep running; netboots wait; no workflow step advances for its hosts; the operator can reassign hosts to another boot node |
| Data layer unreachable from boot node | boot scripts served from the last copy; no enrollment, no power action |
| Host hangs in a step | step deadline (per role, default 30 minutes) moves it to `failed`; retry starts the step again |
| Attestation mismatch | `failed`, measurements recorded, nothing issued |
| Drive fails sanitize | retire continues; drive serial listed for destruction |
| BMC unreachable | step fails with the driver error; no blind retry |

## Testing strategy

- State machine: property tests over every transition with injected
  leader changes, boot-node crashes and driver failures; workflow steps
  checked for idempotence by replaying each one twice.
- Parsers (discovery reports, quotes, CSRs, the boot HTTP surface):
  unit tests and fuzz targets. dnsmasq is a dependency, not our parser.
- Docker and rootless Podman: every workflow with the `simulated` driver
  and simulated hosts; layer migrations both ways under load. DHCP is
  not in these tests (it needs broadcast between real interfaces).
- QEMU end to end (OVMF with Secure Boot, `swtpm`, a bridge in a network
  namespace, a dnsmasq-backed boot node): discovery, enrollment with a
  real TPM quote, a role image booting, wipe with emulated NVMe sanitize.
  Runs in CI where nested KVM is available, else on tikhov on Clark's go.
- Drivers: recorded Redfish (iDRAC 9) and IPMI exchanges replayed; a real
  R640-class run on Clark's go.

## Open questions

Settled with Clark on 2026-11-27: `khold` and `s3_storage` hosts run
the Kythira host image; a storage host carries one role at a time; an
AZ's first hosts are provisioned by a seed control plane (an existing AZ
where there is one, Requirement 14).

1. Where does the hull UKI come from on a real backplane? The host has no
   NIC of its own, so `server-provisioning` proposes a read-only boot
   function presented by helm; harbor uses OVMF HTTP Boot as a stand-in.
2. Default drain deadline for `vm_host`: AWS gives about two weeks for
   retirements; 24 hours suits a home lab. Configurable either way.
3. Can a service layout change without a host reboot? hull reads its
   configuration at boot, so phase 1 applies a layout at the next boot.
   A signed hull command that starts and stops service VMs at run time
   would remove the reboot; it is left until layouts change often enough
   to matter.
4. Can a bare-metal khold node's drives be adopted by a khold service VM
   in place, without evacuating? The node's data format would be the
   same, but its identity changes (the certificate gains the service) and
   any key bound to the host's measurements would change with the image.
   Phase 1 moves the data by drain and re-placement (Requirement 12.4).
5. One service VM image per cell (image-release-pipeline open question
   2): the image bakes the cell's boot name. Carrying the name in hull's
   provisioning frame instead would let one image serve every cell; that
   is a frame change in antikythera hull-host-agent, not needed while a
   fleet has one cell.
6. Kythira host image hosts have no Secure Boot `db` enrollment step.
   server-provisioning enrolls `db` through Redfish on BF2 hosts, and the
   release pipeline signs UKIs with a `db` key (its tasks 4 and 10, with
   `releases/dbx_entry.py` for revocations), but metal has no step that
   puts the fleet's `db` certificate, or a `dbx` update, on a `khold` or
   `s3_storage` host before its first Secure Boot. Until it does, an
   operator enrolls the certificate by hand from
   `releases/fleets/<fleet>.conf`'s `db-cert`, and a rotation (pipeline
   `releases/ROTATION.md`) reaches those hosts only that way.
