# Metal module

The bare-metal host lifecycle for Kythira and antikythera. The module keeps
a registry of every physical host in the fleet and owns the lifecycle that
brings a machine in and takes it out again: discovery, netboot from a
stateless boot layer on the hosts' LAN, TPM-attested enrollment and
certificate renewal, checks before service, drains through the service that
owns the host's data, wipe and retirement. It serves antikythera servers
(through helm, `bit63-org/antikythera` `.kiro/specs/server-provisioning/`)
and the storage hosts that run the Kythira host image alike. The spec is
`.kiro/specs/metal-host-lifecycle/`; this directory follows
`services/README.md`.

Built when `CONFIG_METAL=y` (`services/metal/Kconfig`, off by default).
`configs/ci_full_defconfig` turns it on, so ci.yml builds and tests it;
`configs/ci_no_metal_defconfig` is the module-off configuration
`.github/workflows/metal-module.yml` checks. Its module number is 13.

Antikythera hosts without a helm card (helm in KVM guests on the host,
profile `kvm`; antikythera's `.kiro/specs/cardless-host-option/`) are
served only with `CONFIG_ANTIKYTHERA_CARDLESS_HOSTS=y` (top-level
`Kconfig`, "Service Modules", off by default; the same symbol gates EC2's
relay of their power and service VM orders). Without it metal refuses,
naming the option, to record a hosted key custody, the hosted_software
flag or a layout with service VMs, to enroll a host whose helm runs on
the host or any service VM, and to sanitize through service VMs, and
`kythira-metal-image` will not run a service VM image
(`build_options.hpp`). `configs/ci_full_defconfig` turns it on;
`configs/ci_no_cardless_defconfig` is the default the metal workflow
checks those refusals with.

## Layers

A node runs any non-empty subset of `gateway`, `front_end`, `data` and
`boot`, named in `KYTHIRA_METAL_ROLES` (unset: all four). The boot layer
is stateless and runs on the hosts' LAN; the others may run anywhere it
can reach. A node whose roles are `boot` alone holds no registry: it dials
the data members' boot uplink (`KYTHIRA_METAL_UPLINK_URLS`, mutual TLS),
which knows it by the SHA-256 of its certificate's public key
(`PutBootNode`'s `CertificateFingerprint`; `openssl x509 -pubkey -noout
-in boot.pem | openssl pkey -pubin -outform DER | sha256sum`). Gateway and
front end may run apart from data the same way: a node with neither `data`
nor a Raft group dials the uplink with its own certificate and proposes
and reads the registry over it, and data members serve those calls only to
the keys in `KYTHIRA_METAL_FRONT_END_KEYS` (the same fingerprint, comma
separated). `include/kythira/metal/metal_roles.hpp` parses the variable and
holds the start-time check.

A new AZ's registry can start on a seed AZ's members and move onto its
own: the seed's members name themselves in `KYTHIRA_METAL_VOTERS`, the
new members wait as learners, and an admin moves the voters across one
at a time with `kythira-metal add-registry-member` and
`remove-registry-member`, watching `describe-registry-members`.

A host's self-check report reaches the data layer through its boot node
(`POST /v1/checks`), signed with the host's TPM key. Data members verify
it against the CA that issues host certificates, `KYTHIRA_METAL_HOST_CA`
(default: the node's own CA); a boot node only relays it.

Enrollment reaches it the same way (`POST /v1/enroll/begin` and
`/finish`, relayed by a boot node apart over
`/kythira-metal/v1/boot/enroll/*`). Data members serve it only with that
CA's private key in `KYTHIRA_METAL_HOST_CA_KEY` (and its issuers in
`KYTHIRA_METAL_HOST_CA_CHAIN` when it is an intermediate), and issue host
certificates with it; without the key they answer 501. An enrolled host
renews on the data members' uplink listener
(`/kythira-metal/v1/host/renew/*`) with its current certificate, so
`KYTHIRA_METAL_UPLINK_TLS_CA` must also hold the hosts' CA. With a CA key,
simulated hosts enroll through it too, each with a TPM its serial seeds:
register one with `"EkHash"` from `kythira-metal simulated-ek-hash
<serial>`. `KYTHIRA_METAL_SIMULATED_RENEW_MS` has them renew on a
schedule.

Each host record keeps the SHA-256 of the issuing CA's public key with
its certificate. Before a region's link is cut, `VerifyRegionCutover`
with the region CA's `IssuerKeySha256` lists every host it keeps that is
not yet on that CA (not enrolled, issuer not recorded, or another CA's
certificate) and answers `Ready` only when there are none (task 14a-2a).
During the cut-over `KYTHIRA_METAL_HOST_CA` is a bundle of both CAs and
`KYTHIRA_METAL_HOST_CA_CERT` names the one the key belongs to.

The boot node's iPXE binary comes from `images/ipxe/build.sh --boot-url
https://<boot node>:<port> --ca <CA> --out <dir>`: `snponly.efi` from a
pinned iPXE commit, trusting only that CA, with a script that chains
`/v1/boot?mac=` and otherwise exits to firmware (no shell, no Ctrl-B
prompt, no TFTP after the first fetch). The same inputs give the same
bytes; `--sign-key` and `--sign-cert` sign it for Secure Boot. Point
`KYTHIRA_METAL_IPXE_BINARY` at it, and dnsmasq's TFTP root holds the same
file (task 6a).

The discovery image is `images/uki/build.sh --image discovery --init
kythira-metal-image --kernel <bzImage> --ca <CA> --key <db key> --cert
<db cert> --out <dir>`, with the kernel from `images/kernel/build.sh
--src <linux tree> --out <dir> --build`. Put its `discovery.efi` in the
image directory as `<sha256>.efi` (or in S3) and name it in
`KYTHIRA_METAL_DISCOVERY_IMAGE` as `<sha256>[ <bucket>/<key>]`. The same
image wipes, since its init wipes a host whose provisioning file carries
a wipe token, so `KYTHIRA_METAL_WIPE_IMAGE` defaults to it (task 15a-1).
The iPXE binary must be built from this
tree (its patch), since the chain script passes the provisioning file
beside the image as a systemd credential (task 6b-2).

## What is here

| Path | What | Task |
|---|---|---|
| `include/kythira/metal/metal_roles.hpp` | `KYTHIRA_METAL_ROLES`, the per-layer plan and the start-time check | 1 |
| `include/kythira/metal/registry.hpp` | the host registry: host, image, boot-node, rack, power domain and unclaimed records, the transition table, the never-reused `host_id`, event history, tombstones, client tokens; each host's power-on tier, slot and policy and its BMC's report (az-cold-start 2a) | 2, 2b |
| `include/kythira/metal/service_layout.hpp` | a storage `vm_host`'s service layout: its rules, codec and the provisioning file's `service-vm` lines; what a layout change drains and releases, and the socket split against a reported topology | 18, 19a |
| `include/kythira/metal/service_link.hpp` | joins, refreshes, drains and reboot checks (`absence`) with the owning services (EC2, khold, S3): `host_service`, the leader's `service_agent`, the JSON wire with its strict decoders, and the `sanitize_agent` for drives a layout change released; each host's trust and hosted_software flag, and `eligible` for placement | 11, 19a, 21a |
| `include/kythira/metal/host_checks.hpp` | checks before service: the self-check report, its codec and validity, the role minimums, and every check a report misses against its role and service layout | 9a |
| `include/kythira/metal/host_checks_wire.hpp` | the self-check report's JSON, signed by the host and verified by the data layer (`checks_verifier`, `accept_checks`) | 9b-1 |
| `include/kythira/metal/registry_codec.hpp` | the registry's command, result and snapshot byte codec | 2 |
| `include/kythira/metal/metal_actions.hpp` | the admin API's operations, the `metal:` IAM action table and static-key roles | 3 |
| `include/kythira/metal/metal_api.hpp` | the admin API: SigV4, authorization, client tokens, BMC credentials sealed with KMS, every call of Requirement 2.2 against the registry; `SetHostPowerOn`, `PutPowerDomain`, `DescribePowerDomains` and each host's `PowerOn` (az-cold-start 2a); `BeginRecovery`, `EndRecovery` and `DescribeRecovery` (az-cold-start 12a) | 3 |
| `include/kythira/metal/metal_signer.hpp` | signs an admin API request (the CLI and the tests) | 3 |
| `include/kythira/metal/workflow.hpp` | the workflow engine (`plan`, `workflow_engine`), the `host_power` driver interface and the boot node's `boot_agent` over a `power_step_link` (the registry, or the uplink), which also sets and re-reads each BMC's power-on policy (az-cold-start 2b); recovery mode's entry, exit and withheld actions (az-cold-start 12a) | 4a, 5b-2a |
| `include/kythira/metal/wipe_report.hpp` | the wipe image's per-drive report (sanitize method and status, the TPM cleared), its rules and codec, and the drives it lists for destruction | 12a |
| `include/kythira/metal/redfish_driver.hpp` | the `redfish` power driver over a pinned-certificate transport, its inventory, its power-on policy (`PowerRestorePolicy`, `PowerOnDelaySeconds`; az-cold-start 3), and BMC logins unsealed with KMS | 10a |
| `include/kythira/metal/ipmi_driver.hpp` | the `ipmi` power driver over `ipmitool` (cipher suite 17, the password in the environment; `chassis policy` for the power-on policy, az-cold-start 3), and `run_command` (a child without a shell, with a deadline) | 10b |
| `include/kythira/metal/bmc_drivers.hpp` | the boot node's per-host `redfish` and `ipmi` drivers, built from the host's power settings with the login unsealed once per setting | 10d |
| `include/kythira/metal/wipe_wire.hpp` | the wipe image's report as JSON, and the data layer taking it from a boot node (`accept_wipe`) | 12b |
| `include/kythira/metal/simulated_hosts.hpp` | the `simulated` power driver, simulated hosts with injectable faults and a power-on policy the fleet applies after an outage (az-cold-start 3), and the environment that plays the rest of the system for them | 4a |
| `cmd/kythira_metal/` | the `kythira-metal` CLI: one subcommand per operation | 3 |
| `include/kythira/metal/tpm2_wire.hpp` | bounds-checked decoders for `TPM2B_PUBLIC`, `TPMS_ATTEST` (quote, certify) and `TPMT_SIGNATURE` | 8 |
| `include/kythira/metal/tpm2_crypto.hpp` | object names, KDFa/KDFe, MakeCredential (RSA and ECC EKs), ActivateCredential in software, TPM signature checks | 8 |
| `include/kythira/metal/enrollment.hpp` | begin/finish enrollment and renewal, the PCR policy (image PCR 11, provisioning PCR 15, firmware PCRs pinned at first boot), CSR and key-binding checks, enrollment windows | 8 |
| `include/kythira/metal/enrollment_issuer.hpp` | signs the host's CSR with core's CA, naming the host (and the antikythera server), or an S3 service VM's naming the host and the service | 8, 19b |
| `include/kythira/metal/service_vm_enrollment.hpp` | when an S3 service VM may enroll (after its host, in this boot) and its PCR policy from the host's record and its image's PCR 13 | 19b, 7c-1 |
| `images/uki/build.sh --image service_vm`, `images/kernel/service-vm.config`, `images/uki/pcr13.py`, `tests/tools/service_vm_boot_check.py` | the S3 service VM image: the host image's root and a service marker in a PVH vmlinux; the init enrolls it as the host's service VM from the provisioning file hull passes as its initrd; PCR 13 predicted for `PutImage`; the check boots it in QEMU on the TPM its host enrolled with | 7c-2 |
| `image_init.hpp` `decode_akpv_frame`, `image_heartbeat.hpp`, `build.sh --image service_vm --boot-url` | the service VM reads hull's binary AKPV v3 frame, enrolls through the boot node its command line names, and beats to hull on vsock port 2051 every 5 s | 7c-3 |
| `include/kythira/metal/image_khold_vm.hpp`, `build.sh --image service_vm --service-vm khold --ak-khold`, `tests/tools/khold_vm_boot_check.py` | the khold service VM image: the init takes the host from hull's frame, readies the drives and runs antikythera's `ak-khold` (helm's sideband on vsock 2050, its own heartbeat to hull) with `khold_node` under it, from the image's `KYTHIRA_KHOLD_VM_*` settings; no TPM and no boot node, since helm enrolls it; the check boots it in QEMU with vhost-vsock | khold 32 |
| `include/kythira/metal/akpv_frame.hpp`, `service_vm_enrollment.hpp` `service_vm_frame_fault` | antikythera's AKPV frame decoder, shared by the service VM init and the data layer; an antikythera host's PCR 15 taken from its own attested quote, and a service VM's frame checked against it and the host record's layout | 16a |
| `include/kythira/metal/helm_driver.hpp` | the `helm` power driver (with its power-on policy, `helm_timing`: the whole wait as helm's tier delay plus one-second slots), the helm drive sanitizer and the helm report agent (helm's profile, custody, service VMs and split into the host record, `helm_faults`), over the EC2 module's helm relay (`KYTHIRA_METAL_HELM_RELAY`) | 16c, az-cold-start 2c |
| EC2 module `ec2_helm_relay.hpp` | the EC2 half of the `helm` driver: `host_power` through the EC2 outbox, helm's identity and service VM reports kept per server, and the JSON relay metal calls | 16b |
| `include/kythira/metal/enrollment_json.hpp` | the enrollment messages as JSON (design "Enrollment wire format"), including the window bodies | 8, 21b |
| `include/kythira/metal/enrollment_service.hpp` | the data layer answering enrollment and renewal from the registry: the policy from the host's image, pinned PCRs and provisioning file, the committed session, the CA, and the host's move to `checking`, `failed` or `cordoned`; `make_enrollment_handler`, which the boot surface and the uplink serve; `serve_host_renewal` on the uplink listener; an S3 service VM's enrollment and renewal into the host's `service_credentials`; enrollment and renewal through an enrollment window (`accept_window_enroll`, `accept_window_renew`), only for the key the operator confirmed unless the window was opened without confirmation | 8b-1, 8b-2, 8b-3, 7c-1, 21b |
| `include/kythira/metal/simulated_tpm.hpp` | a software TPM producing the same structures, for simulated hosts and tests; seeded from a serial (`simulated_ek_hash`) for simulated hosts enrolling through the daemon | 8, 8b-4 |
| `tests/tools/gen_swtpm_vectors.py`, `tests/tools/swtpm_enrollment_check.py` | record the swtpm vectors; enroll swtpm live through `metal_tpm_tool` | 8 |
| `include/kythira/metal/discovery.hpp` | the discovery report, its strict decoder, the class it implies, and the data layer's match (`accept_discovery`) | 5a |
| `cmd/metal_image/`, `include/kythira/metal/image_init.hpp` | `kythira-metal-image`, `/init` of the boot images: measures the provisioning file into PCR 15, then (discovery) reports the machine to its boot node and powers off | 6b-1 |
| `images/kernel/`, `images/uki/`, `tests/tools/discovery_boot_check.py` | the boot images' kernel (`allnoconfig` plus `metal.config`) and the signed UKI build (initramfs of the init, its libraries and the CA; PCR 11 predicted); the check network-boots the discovery image in QEMU under Secure Boot with swtpm | 6b-2 |
| `images/ipxe/patches/` | the one change to iPXE: images named `<dir>/<file>` served as a directory, so the provisioning file reaches systemd-stub as a credential | 6b-2 |
| `include/kythira/metal/host_attestation.hpp`, `tests/metal_host_attestation_test.cpp` | a role image's enrollment in raw TPM commands (AK and TLS key as owner primaries, ActivateCredential, Quote, Certify, a TPM-signed CSR); the swtpm suite enrolls, renews and is cordoned through the data layer's handlers | 7a |
| `include/kythira/metal/image_wipe.hpp`, `include/kythira/metal/wipe_json.hpp`, `tests/metal_wipe_image_test.cpp` | the wipe image: NVMe Sanitize and ATA Secure Erase per drive, TPM2_Clear, the report posted to the boot node; scripted drives, the data layer's `accept_wipe`, and a swtpm clear | 12c |
| `include/kythira/metal/image_checks.hpp`, `include/kythira/metal/host_checks_json.hpp`, `tests/metal_image_checks_test.cpp` | a role image's self-checks: drive health, IOMMU groups, links, Secure Boot and topology from sysfs, signed in the TPM and posted, the step learned from the data layer's 409 | 7b-1 |
| `include/kythira/metal/tpm_key_provider.hpp`, `cmd/metal_tpm_provider/`, `tests/metal_tpm_provider_test.cpp` | `kythira-metal-tpm.so`, the OpenSSL provider a host image's node binary signs TLS through: a `KYTHIRA METAL TPM KEY` file (the TLS key's 32 unique bytes) decodes to an EC key the TPM makes again, signed by `TPM2_Sign`; the init's state directory (`node.pem`, `tls.key`, `openssl.cnf`) and the service's `OPENSSL_CONF` and `KYTHIRA_NODE_TLS_*`; the swtpm suite runs mTLS handshakes with it | 7b-2a |
| `include/kythira/metal/image_data_drives.hpp`, `tests/metal_image_drives_test.cpp`, `images/uki/build.sh --image host` | the Kythira host image: a node binary, the TPM key provider and mke2fs in the UKI; the init orders data drives by serial, formats only blank ones, mounts them under `/var/lib/kythira`, and starts the node with the image's `service.env` under this host's id, drives and TLS identity | 7b-2b |
| `include/kythira/metal/image_boot_cache.hpp`, `tests/metal_boot_cache_test.cpp`, boot node `GET /v1/lkg` | the host's last-known-good copy (az-cold-start 4a): a boot-cache partition on drive 0, promotion after enrollment and checks (two copies kept), a cached boot that boots on, rolls back or netboots by what the boot node says, and keys sealed to PCRs 7, 11 and 15 for a boot with the boot layer down | az 4a |
| `tests/tools/lifecycle_boot_check.py` | one QEMU machine from discovery to retirement against the real daemon: discovered, registered, provisioned, enrolled, checked, joined, drained, wiped, retired; with `--service` its role image is the host image, whose khold_node answers TLS as the enrolled host | 15a-2, 7b-2b |
| `tests/tools/network_boot_check.py` | the boot network in QEMU: a bridge in the harness's own network namespace, a router's DHCP, the boot node's dnsmasq for proxyDHCP and TFTP; a storage and a diskless host from discovery to retirement together | 15b |
| `include/kythira/metal/host_tpm.hpp`, `hardware_inventory.hpp`, `image_https.hpp` | the images' TPM 2.0 commands over `/dev/tpmrm0`, the machine read from sysfs and procfs, and their HTTPS client checked against the image's CA | 6b-1 |
| `include/kythira/metal/boot_uplink_wire.hpp` | a boot node apart from the data layer: the uplink's calls over mutual TLS (snapshot, discovery, power steps and power reports), `remote_uplink`, the sealed last-copy cache and the S3 image cache | 5b-1, 5b-2a |
| `include/kythira/metal/registry_link.hpp` | the gateway and front end apart from data: the registry link's propose and read calls a data member serves its listed front ends, and `remote_registry` over them | 14-1 |
| `include/kythira/metal/supervised_child.hpp`, `dnsmasq_child.hpp` | the boot node's children: a supervised child (no shell, restarted with a growing delay, stopped with SIGTERM then SIGKILL, never outliving the boot node) and dnsmasq run from `dnsmasq_config`, restarted only when its configuration changes | 5b-2b |
| `include/kythira/metal/s3_image_fetch.hpp` | the S3 image cache's fetch: a path-style GET signed with SigV4 as the boot node's S3 identity | 5b-2b |
| `images/ipxe/build.sh`, `tests/tools/ipxe_boot_check.py` | the boot node's iPXE binary, built reproducibly from a pinned commit with Kythira's CA and the chain script; the check builds it twice and boots it in QEMU against a boot node of that CA and one of another | 6a |
| `include/kythira/metal/boot_layer.hpp` | what each host boots by state, the measured provisioning file and its PCR 15, boot snapshots, the dnsmasq proxyDHCP configuration, the uplink and image store interfaces, and the boot surface without a transport (`boot_server`) | 5a |
| `include/kythira/metal/metal_raft.hpp` | the registry as a Raft group on a multi-raft host, and `raft_registry` | 4b |
| `cmd/metal_node/` | the daemon: `metal_module.hpp` (service module 13: the registry group, the admin API listener with leader redirects, the leader's workflow passes, simulated hosts; the boot uplink's mutual-TLS listener on data members; a boot node apart with no registry, its last copy and its boot surface; the boot node's dnsmasq and S3 image cache; its BMC drivers, with `bmc_https.hpp`, the Redfish HTTPS that accepts only the pinned certificate; the admin API apart over the registry link), its kythira_node registrar, and `main.cpp`; `--self-test` and `--roles` still work where the daemon is not built | 1, 4b, 5b-2a, 5b-2b, 10d, 14-1 |
| `docker/metal_node/`, `tests/docker/` | the node image and the container scenario: every workflow under Docker and rootless Podman (`docker-metal-node-tests`), a boot node apart driving hosts over the uplink with dnsmasq and its last copy (`compose-boot.yml`), every layer moving apart and back under load with a boot node handover (`compose-layers.yml`), and a region seeded from another AZ, moved onto its own members and CA and cut off (`compose-region.yml`) | 4c, 5b-2c, 14-2, 14a-2b |

## Core pieces used

| From core | Used for |
|---|---|
| `kythira_core_headers` | the public headers: `raft/layer_roles.hpp`, `raft/service_module.hpp`, `raft/certificate_authority.hpp`, `raft/sigv4_verifier.hpp`, `raft/aws_request_authorizer.hpp`, `raft/static_key_authorizer.hpp`, `raft/module_interfaces.hpp` (`kms_endpoint`), `raft/mtls_https_client.hpp` (the CLI), `raft/multi_raft.hpp`, `raft/kythira_node_host.hpp`, `raft/beast_https_server.hpp` (the daemon) |
| `certificate_authority` | issuing host certificates (`enrollment_issuer.hpp`, `enrollment_service.hpp`; linked by the tests that use it) |
| `boost_json` | the enrollment messages and the admin API |
| `OpenSSL::SSL`, `Threads::Threads` | the CLI's HTTPS client and the daemon's listener |
| `network_simulator`, `kythira_host_node_id`, the Beast transport | the daemon's future backend, node ids and Raft transport (`kythira_metal_node_common`) |
| `OpenSSL::Crypto` | SigV4, TPM attestation, certificates |
| `cmake/kythira_test_helpers.cmake` | `add_raft_completion_test`, `kythira_scale_test_timeouts()` |

## What a split into its own repository would still need

Nothing beyond the other modules' list (services/README.md): the module
includes only core public headers, and the boundary list names only the
daemon's `multi_raft_impl.hpp`.

## Tests

Every module test carries the labels `metal` and `metal-module`:

```
ctest --test-dir build -L '^metal$' --output-on-failure
```
