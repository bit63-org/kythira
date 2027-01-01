# Implementation Plan

Depends on IAM (SigV4, authorizer), service colocation (module
interface), KMS (BMC credential encryption), the certificate authority
(issuance, CRL), and the shared core pieces of
`.kiro/specs/kinesis-independent-layers/`. Integrates with the EC2
module (placement exclusion, scheduled events), khold (`evacuate`) and S3
(re-placement). On the antikythera side it pairs with
`.kiro/specs/server-provisioning/` in `bit63-org/antikythera`. Each task
is one PR unless noted.

- [x] 1. Module skeleton
  - `METAL` Kconfig option, `services/metal/`, module number 13 in
    `module_numbers`, boundary list, `configs/ci_no_metal_defconfig`,
    `metal-module.yml` (Docker and rootless Podman)
  - Done: `KYTHIRA_METAL_ROLES` (`metal_roles.hpp`; `boot` rides on the
    shared fourth role bit) and the `metal_node` placeholder. The
    workflow's container job joins with task 4, the first daemon that
    serves requests, as the other modules' did.
  - _Requirements: 15.1_

- [x] 2. Host registry state machine
  - Host, image, boot-node and unclaimed records; allowed transitions;
    `host_id` allocator that never reuses; event history; tombstones
  - Property tests over every transition with leader changes
  - Done: `registry.hpp` (`registry_state_machine`, a
    `kythira::state_machine`) and `registry_codec.hpp`. All four record
    kinds live in one registry group for now (design "State and
    layout"). Transitions name the state they expect and may name the
    version they read, so a step re-proposed after a leader change
    applies at most once; client tokens (Requirement 2.3) answer a retry
    with the first result. The clock is the leader's stamp in each
    command. No two live hosts share an EK, MAC or serial; a retired
    host is a tombstone. Firmware PCRs are pinned at the first
    `enrolling → checking`, and a later enrollment with different values
    is refused. The property test runs random operations through a
    simulated log with leader changes (entries lost or kept, clients
    retrying), followers restored from snapshots, and requires every
    allowed transition taken, replicas byte-identical, ids never reused,
    and every history append-only and replaying through the table.
  - Rack records (Requirement 1.7) arrived in the spec after this was
    built and are task 2b.
  - _Requirements: 1.1-1.6_

- [x] 2b. Rack records
  - `r/<rack_id>` records naming the network spine, in the catalog
    group; a host names its rack (optional, operator-set, never
    inferred); `RegisterRack`, `UpdateRack`, `DescribeRacks` with
    `metal:` actions and CLI verbs; the EC2 server record carries the
    host's rack and spine and follows an operator's change
  - Property tests extended with rack operations
  - _Requirements: 1.1, 1.7, 2.2, 8.1_
  - Done: `rack_record` (id, spine, power domain) in the registry's
    catalog, `register_rack_command` / `update_rack_command`, and a
    `rack` on the host record, set at registration or by `UpdateHost` in
    any state and recorded in its history; a host may name only a rack
    that exists. The power domain is on the rack because Requirement 17.6
    has khold and S3 take it from metal and no record held it. Host
    commands carry the rack as a field appended after the old ones, so
    entries written before it still decode (as no rack), and the snapshot
    is version 2 with version 1 still restoring. `RegisterRack` and
    `UpdateRack` are catalog calls (admin keys); `DescribeHosts` shows a
    racked host's `FailureDomain` (rack, spine, power domain), which is
    what EC2, khold and S3 read. The EC2 server record half waits for
    EC2's server records (ec2-compatible-api tasks 5 and 7); task 11's
    join hands the host's failure domains to the owning service and
    re-sends them when the operator changes them.

- [x] 3. Admin API, action table and CLI
  - JSON over HTTPS, SigV4, `metal:` actions, client tokens, every call
    of Requirement 2.2 against the registry; `kythira-metal` CLI
  - BMC credentials encrypted with KMS, never returned or logged
  - Done: `metal_actions.hpp` (operations, IAM action table, static-key
    roles), `metal_api.hpp` (transport-free handler over
    `registry_access`, `credential_sealer` / `kms_credential_sealer`),
    `metal_signer.hpp`, and `cmd/kythira_metal`. AWS JSON 1.1 framing
    (`X-Amz-Target: KythiraMetal_20261127.<Op>`) so any SigV4 client
    works. The catalog (images, boot nodes, unclaimed reports) has calls
    too. Provision, Reprovision, Drain and Deprovision set a host goal
    in the registry (added here) that task 4's engine drives; Cordon,
    Uncordon, DeclareHostLost and RetireHost are direct transitions.
    OpenEnrollmentWindow commits the window to the host record. Client
    tokens are scoped per caller (SHA-256 of ARN and token). Serving the
    handler on the gateway's HTTPS listener joins metal_node with task 4.
  - _Requirements: 2.1-2.5_

- [x] 4. Workflow engine and simulated driver
  - Committed steps with idempotent side effects and step deadlines;
    the driver interface; the `simulated` driver and simulated hosts
  - Each step replayed twice in tests
  - _Requirements: 1.5, 5.1, 5.6, 5.7, 16.1, 16.3_

- [x] 4a. Engine, boot-node step agent and simulated driver
  - Done: steps are committed to the host record (`begin_step`,
    `step_power`, `report_step` in the registry) before any side effect.
    `workflow.hpp` holds `plan` (one pure decision per host: begin the
    state's step, move on when it is done, fail on a deadline or a
    failed step, retry after a goal is set again on a failed host), the
    `workflow_engine` that proposes it, the `host_power` driver interface
    and the `boot_agent` that does power steps. The agent records
    "started" before acting and "done" after; a step found started but
    not done is resumed by reading the power state and powering on only
    a host that is off, so a crash never repeats a power action.
    `simulated_hosts.hpp` holds the `simulated` driver, a fleet with
    injectable faults, and an environment that plays the boot layer,
    enrollment, checks, owning services and wipe image. Tests replay every
    step twice (byte-identical state), crash mid-step, lose and duplicate
    commands at random, and check deadlines and the manual driver.

- [x] 4b. Serve it
  - `metal_node` serves the admin API over a Raft-backed registry and
    runs the engine on the leader and the agent on boot nodes
  - Done: `metal_raft.hpp` puts the registry on a multi-raft host as the
    module's local group 1 (`raft_registry` proposes through the log and
    reads only on a leader that has applied an entry of its term).
    `cmd/metal_node/metal_module.hpp` is service module 13 for metal_node
    and kythira_node (`kythira_metal_module`, `KYTHIRA_SERVICES=metal`):
    the admin API on the module's HTTPS listener, a 307 with
    `LeaderEndpoint` from a member that does not lead (the CLI follows
    it, signing again), and the leader's passes of the engine, the boot
    agent and, with `KYTHIRA_METAL_SIMULATED_HOSTS=1`, simulated hosts.
    BMC credentials are sealed through a co-located KMS module
    (`KYTHIRA_METAL_BMC_KMS_KEY`). Until task 5 links boot nodes to the
    data layer, every layer runs beside data. `metal_module_test` runs
    whole in-process nodes: a restart, a follower's redirect and a leader
    stopped mid-workflow.

- [x] 4c. Container job
  - The module's compose scenario under rootful Docker and rootless
    Podman: three metal_node containers with simulated hosts, the CLI
    driving every workflow, a member killed on the way
  - _Requirements: 16.3_
  - Done: `services/metal/docker/metal_node/Dockerfile` (metal_node and
    kythira-metal), `tests/docker/compose.yml` (three members by service
    name, no static IPs, no privileges) and
    `metal_lifecycle_scenario_test`: three hosts provisioned with a member
    SIGKILLed while they boot, then reprovision, drain and deprovision
    with another member killed, every call made with kythira-metal inside
    a member's container against a member that may not lead.
    metal-module.yml's container job runs it under Docker and rootless
    Podman; `docker-metal-node-tests` runs it locally.

- [x] 5. Boot layer: HTTPS surface and dnsmasq supervision
  - Boot scripts by host state, image cache from S3, discovery and
    report endpoints, provisioning files; dnsmasq in proxy mode with
    TFTP, configured per assigned MAC; outbound mTLS to the data layer;
    last-copy cache for Requirement 14.5; one boot node per host
  - Fuzz targets for the HTTP surface and report decoders
  - _Requirements: 4.1-4.6, 14.5, 15.2, 15.4, 16.2_

- [x] 5a. The boot layer's core, without a transport
  - Discovery reports decoded strictly and matched by the data layer;
    boot scripts by host state; provisioning files the data layer can
    measure; boot snapshots with their codec; the dnsmasq configuration;
    the boot surface over an uplink that may be down; seeded-mutation
    fuzzing of every parser
  - _Requirements: 3.1-3.4, 4.1-4.4, 4.6, 14.5, 15.4, 16.2_
  - Done: `discovery.hpp` (the report, `derived_class`,
    `accept_discovery`: unclaimed, `registered -> discovered` for a host
    assigned to the reporting boot node, nothing for another boot node's
    host or a serial or EK that differs) and `boot_layer.hpp`
    (`boot_action_for`, `provisioning_file` and `provisioning_pcr_for`,
    `build_boot_snapshot` with its codec, `boot_script`,
    `dnsmasq_config`, `boot_uplink` and `local_uplink`,
    `directory_image_store`, `boot_server`). Simulated hosts now report
    discovery through `accept_discovery`. `metal_boot_layer_test` and
    `metal_boot_fuzz_test`. The repository's fuzz convention is the
    seeded-mutation Boost test (no libFuzzer harness exists in Kythira),
    which the sanitizer legs run.

- [x] 5b. Serve the boot layer
  - The boot surface over HTTPS on the LAN, the data layer's internal
    endpoints for boot nodes, the mTLS uplink, the S3 image cache, the
    encrypted last-copy cache, dnsmasq as a supervised child, and a
    boot-only `metal_node`
  - _Requirements: 4.4, 4.5, 14.5, 15.2_

- [x] 5b-1. The uplink, the last copy and the image cache
  - Done: `boot_uplink_wire.hpp`. The data layer's two uplink calls
    (`serve_boot_uplink`: `GET /kythira-metal/v1/boot/snapshot` and
    `POST /kythira-metal/v1/boot/discovery`), which know the caller only
    by its client certificate's registered fingerprint (403 otherwise),
    serve each boot node its own snapshot, and record it as seen at most
    once a minute; `remote_uplink`, the boot node's `boot_uplink` over a
    mutual-TLS transport; `boot_snapshot_cache`, the last copy sealed
    with AES-256-GCM under the boot node's own key with its id as
    associated data, replaced atomically and read back at start; and
    `s3_image_cache`, which fetches a missing image from S3 and moves it
    into the cache only once its SHA-256 matches the record.
    `metal_boot_uplink_test`
  - _Requirements: 4.4, 4.5, 14.5_

- [x] 5b-2a. A boot node apart
  - Done: the boot uplink's power-step calls
    (`GET /kythira-metal/v1/boot/power-steps`, `POST
    /kythira-metal/v1/boot/power`), so the boot agent (workflow.hpp, now
    over a `power_step_link`) drives its hosts' power from a node with no
    registry; a power report is refused (403) for another boot node's
    host. The core HTTPS server gives each verified client's key
    fingerprint (`request_context::client_key_sha256_hex`, SHA-256 of the
    SubjectPublicKeyInfo), which `PutBootNode` registers. `metal_module`:
    data members serve the uplink on a mutual-TLS listener
    (`KYTHIRA_METAL_UPLINK_PORT`), followers answering 307 with the
    leader's `UplinkEndpoint`; a `KYTHIRA_METAL_ROLES=boot` node holds no
    Raft group, dials `KYTHIRA_METAL_UPLINK_URLS` in turn, seals each new
    snapshot as its last copy and serves it at start, and serves the boot
    surface on `KYTHIRA_METAL_BOOT_PORT` (images streamed from
    `KYTHIRA_METAL_IMAGE_DIR`). In-process test: a host driven to service
    by a boot node apart, then the boot node restarted with the data
    layer down serving its sealed copy
  - _Requirements: 4.5, 14.5, 15.2_

- [x] 5b-2b. The boot node's children
  - As built: `supervised_child` (supervised_child.hpp) runs a program
    from an argument vector (no shell), restarts it after it exits with a
    delay that doubles to 30 s and resets once it has run a minute, stops
    it with SIGTERM then SIGKILL, and asks the kernel to SIGTERM it if the
    boot node dies. `dnsmasq_child` (dnsmasq_child.hpp) writes
    `dnsmasq_config` of the current snapshot (the last copy included) to
    `<data>/dnsmasq.conf`, copies the iPXE binary into `<data>/tftp`, and
    restarts dnsmasq only when what it reads changes, since dnsmasq reads
    its configuration only at start (`KYTHIRA_METAL_DNSMASQ`, `_SUBNET`,
    `_INTERFACE`). The S3 image cache sits behind the boot surface when
    `KYTHIRA_METAL_IMAGE_S3_ENDPOINT` is set: a path-style GET signed with
    SigV4 as the boot node's S3 identity (`KYTHIRA_METAL_IMAGE_S3_KEY_FILE`,
    s3_image_fetch.hpp), kept only once its digest matches the record.
    Tests: the supervisor and dnsmasq with a stand-in binary
    (metal_boot_children_test), the signature checked by the S3 verifier
    (metal_boot_uplink_test), and in metal_module_test the boot node apart
    with dnsmasq running, restarted per changed configuration and serving
    its last copy, and a role image fetched from a stand-in S3 that checks
    each signature. The generated configuration passes `dnsmasq --test`
    (2.91) and runs a proxyDHCP and TFTP service
  - _Requirements: 4.4, 15.2, 15.3_

- [x] 5b-2c. The boot node in the container scenario
  - As built: services/metal/tests/docker/compose-boot.yml runs three data
    members (gateway, front end, data; the uplink on 8472) and `boot-1`
    with `KYTHIRA_METAL_ROLES=boot`, dnsmasq and a sealed last copy. The
    scenario makes a throwaway PKI with the openssl command line before
    `up` (certificates named by service name) and registers the boot
    node's key fingerprint. Simulated hosts on a data member without the
    boot role now run the hosts' side alone, playing each powered step's
    boot that a boot node apart powered. The case brings two hosts to
    service through a data member killed on the way, checks dnsmasq runs
    with both MACs tagged, then stops the whole data layer and restarts
    the boot node, which serves its last copy and runs dnsmasq from it.
    The node image carries dnsmasq-base; `boot-1` alone gets NET_ADMIN and
    NET_RAW, which dnsmasq requires for any DHCP (proxy included; Podman,
    unlike Docker, leaves NET_RAW out by default) and rootless Podman
    grants in the container's own network namespace. The module
    logs a dnsmasq exit it did not ask for. Boot node handover between two
    boot nodes is task 14
  - _Requirements: 4.4, 4.5, 14.5, 15.2_

- [x] 6. iPXE build and discovery image
  - [x] 6a. iPXE `snponly.efi` with embedded CA and script, built
    reproducibly (`images/ipxe/build.sh`, pinned v2.0.0), optionally
    signed with `sbsign`; checked by two builds giving the same bytes and
    a QEMU/OVMF network boot that chains a boot node of Kythira's CA and
    refuses another CA's (`metal_ipxe_boot`)
  - [x] 6b. A signed discovery UKI that reports hardware and powers off
    (with the image pipeline of task 7, which follows hull's UKI build,
    antikythera hull task 10)
    - [x] 6b-1. The images' init, `kythira-metal-image`: TPM commands
      framed by hand over `/dev/tpmrm0` (EK by the L-2 template, PCR
      extend and read; checked against swtpm), PCR 15 extended with the
      provisioning file before it is read, the hardware inventory from
      sysfs, the report posted over HTTPS against the image's CA with
      retries, then power off (`metal_image_test`,
      `metal_host_tpm_swtpm`)
    - [x] 6b-2. The kernel (`images/kernel/`), the signed UKI build
      (`images/uki/`) and a QEMU boot under Secure Boot with swtpm,
      chained by the 6a iPXE binary, whose report matches the VM
      (`discovery_boot_check.py`, the Metal Module workflow's images
      job); the provisioning file rides as a systemd credential, with
      an iPXE patch serving it from a directory
  - _Requirements: 3.1-3.4, 4.2_

- [ ] 7. Kythira host image
  - Signed read-only UKI on the hull build pipeline that runs one node
    binary (khold or S3 storage) with data on local drives; init
    measures the provisioning file before reading it
  - The same content built as a service VM image (antikythera image kind
    `service_vm`), booted by Cloud Hypervisor, signed with the same keys,
    with expected measurements recorded per image
  - _Requirements: 4.4, 4.6, 17.4_
  - [x] 7a. The init's role-image half: it reads a role image's
    provisioning file (strictly, as discovery's), measures it into PCR
    15 and enrolls with the machine's TPM in raw commands
    (`host_attestation.hpp`: AK and TLS key as owner primaries,
    ActivateCredential under the EK's PolicySecret, Quote, Certify, a
    CSR signed by `TPM2_Sign`), writes the certificate and the keys'
    unique values under `/run/kythira`, then runs the image's service;
    checked against swtpm through the data layer's own enroll, renew and
    cordon (`metal_host_attestation_swtpm`)
  - [x] 7b-1. The role image checks itself once enrolled: drive health
    (NVMe health log, SATA SMART status), IOMMU groups, links, Secure
    Boot, topology; signed in the TPM and posted, its step learned from
    the data layer's 409 (`image_checks.hpp`, `metal_image_checks_test`)
  - [x] 7b-2. The host image build (a node binary in the UKI, its data
    drives, TLS from the TPM-held key) and a QEMU boot that enrolls
    - [x] 7b-2a. TLS from the TPM-held key: `kythira-metal-tpm.so`, an
      OpenSSL provider that decodes a `KYTHIRA METAL TPM KEY` file (the
      TLS key's unique bytes) into an EC key the TPM makes again and
      signs with by `TPM2_Sign`, so any node binary's
      `KYTHIRA_NODE_TLS_KEY` works unchanged; the init writes the key
      file, `node.pem` and `openssl.cnf` and starts the service with
      `OPENSSL_CONF` and `KYTHIRA_NODE_TLS_*` (`tpm_key_provider.hpp`,
      `metal_tpm_provider_test`, mTLS handshakes against swtpm in
      `metal_tpm_provider_swtpm`)
    - [x] 7b-2b. The host image build with a node binary and the provider
      staged, its data drives formatted and mounted by the init, and a
      QEMU boot whose node serves TLS with the enrolled certificate
      (`images/uki/build.sh --image host`, `image_data_drives.hpp`,
      `metal_image_drives_test`; `lifecycle_boot_check.py --service`
      runs khold_node in the host image in the Metal Module's
      `lifecycle` job)
  - [x] 7c. The `service_vm` build of the same content, its PCR 13
    recorded per image
    - [x] 7c-1. The catalog's half: a `vm_host` image records the PCR 13
      its slot's extra files leave (`PutImage` `Pcr13`, appended to the
      command; registry snapshot v12), and an S3 service VM enrolls and
      renews through the data layer's four calls instead of a 501:
      admitted once its host has enrolled in this boot, quoted against
      the host's PCRs plus that PCR 13, its session, attestation key and
      certificate kept in the host's `service_credentials`
      (`begin_service_enrollment_command` kind 23,
      `set_service_certificate_command` kind 24) and never in the host's
      own; renewal over mutual TLS under the VM's
      `...:service:s3_storage` certificate; a mismatched quote refuses
      the VM and moves the host nowhere; the host's next boot clears the
      credentials and a wipe or loss revokes them with the host's
      (`metal_enrollment_service_test`, `metal_registry_test`,
      `metal_api_test`)
    - [x] 7c-2. The `service_vm` image: the same init and node binary as
      a PVH kernel with its initramfs built in, the host's provisioning
      file from hull, enrollment as the service VM, and the PCR 13 a slot
      carrying it leaves predicted for `PutImage`
      - Done as `images/uki/build.sh --image service_vm` (the host
        image's root plus the `/etc/kythira/service-vm` marker, built
        into `images/kernel/service-vm.config`'s vmlinux),
        `images/uki/pcr13.py`, the init's service-VM mode (marker found:
        the provisioning file from `/kythira/host-provisioning` in the
        initrd hull hands it, PCRs printed but none extended, enrollment
        with the service, then the drives and node as the host image) and
        `--enroll-only`/`--boot-url`/`--tpm tcp:` for harnesses;
        `metal_host_attestation_test`'s swtpm case and
        `tests/tools/service_vm_boot_check.py` (the Metal Module
        workflow's service-vm job) cover it. Hull's half (AntiKythera
        hull task 12) was unbuilt, so the check played the host with
        metal's text file
    - [x] 7c-3. What hull task 12 as built hands the VM (AK #355-#362):
      the init reads antikythera's binary AKPV frame (version 3, with the
      host's service-vm lines as its layout) from
      `/kythira/host-provisioning`, takes the host from its server id and
      the boot node from the image's own `kythira.boot_url=` command-line
      word (hull passes no command line and the frame names no boot
      node), and while its service runs writes one byte every 5 s to hull
      on vsock port 2051 (host CID 2), reconnecting after a failure;
      hull fences a VM that misses three beats
      - Done as `image_init.hpp` `decode_akpv_frame` (as strict as
        antikythera's `decode_provisioning`: exact size, reserved bits
        zero, versions 1-3) and `service_vm_host_from_frame`,
        `image_heartbeat.hpp` (`parse_endpoint`, `beater` over AF_VSOCK
        or TCP), `images/uki/build.sh --image service_vm --boot-url URL
        [--heartbeat tcp:HOST:PORT]` through `images/kernel/build.sh
        --cmdline-extra` into `CONFIG_CMDLINE`; `metal_image_test`
        (`service_vm_frame`) and `service_vm_boot_check.py`, which now
        hands the VM a v3 frame and takes its beats over TCP (QEMU's
        user network has no vsock). metal's text file is still read
        when the initrd holds no frame
      - The host's PCR 15 on an antikythera host is helm's frame, which
        metal cannot predict (it carries the boot epoch and sequence
        floor); that is task 16's, below
      - Release packing: antikythera #362 makes each image's signed
        descriptor name its service, so whatever packs a Kythira
        service VM image with `ak-image-pack --host --kind service-vm`
        must pass `--service s3_storage` (and the khold service VM
        image of khold task 32, `--service khold`). Kythira has no
        release pipeline that packs images yet (fleet-cells task 9 is
        antikythera's); the one that does must pass them. That pipeline
        is specified in `.kiro/specs/image-release-pipeline/`
        (Requirement 4.3)

- [x] 8. TPM enrollment and renewal
  - Credential activation, quote verification against per-image PCR 11
    and pinned PCRs 0, 2, 7; CSR issuance with the CA; 7-day renewal
    with a fresh quote; enrollment windows for hosts without a TPM
  - Fuzz targets for quote and CSR decoding
  - Done as the library the registry (task 2), the admin API (task 3, for
    `OpenEnrollmentWindow`) and the boot layer (task 5, which serves the
    JSON) call: `tpm2_wire.hpp`, `tpm2_crypto.hpp`, `enrollment.hpp`,
    `enrollment_issuer.hpp`, `enrollment_json.hpp`, and `simulated_tpm.hpp`
    for task 4's simulated hosts. Formats in design "Enrollment wire
    format". Checked against swtpm: recorded vectors in the unit tests and
    a live enrollment (`metal_swtpm_enrollment`) where swtpm is installed.
    Kythira has no libFuzzer harness, so the fuzz targets are seeded
    mutation tests like the other modules'.
  - _Requirements: 6.1-6.6, 9.1-9.2, 16.2_

- [x] 8b. Enrollment served
  - Task 8 built the checks; nothing answered them: the simulated hosts
    moved themselves through `enrolling`, and the registry kept no
    attestation key or session. Task 14a (every host renewing against the
    region's own CA) and task 15 (a QEMU host enrolling) need it served
  - [x] 8b-1. The data layer's side (`enrollment_service.hpp`): begin
    takes a `booting` host to `enrolling`, builds its policy from the
    registry (PCR 11 from its image, its pinned firmware PCRs, PCR 15
    from the provisioning file served this boot) and commits the session
    (`begin_enrollment_command`, registry snapshot v10) before answering;
    finish checks the evidence against the committed session, has the CA
    sign and moves the host to `checking` with the serial, the PCRs to pin
    and the attestation key, now kept on the record. A genuine quote of
    an unexpected boot fails the host with every mismatched PCR named
    (6.6); renewal under the current certificate replaces the serial, and
    its mismatch cordons a host in service (9.2). Service VMs were refused
    until the image catalog recorded PCR 13 (task 7c-1 serves them)
    (`metal_enrollment_service_test`)
  - [x] 8b-2. On the wire: the boot surface's `POST /v1/enroll/begin` and
    `/finish` beside the data layer, relayed unchanged over the uplink
    (`/kythira-metal/v1/boot/enroll/*`) from a boot node apart for its own
    hosts only (`make_enrollment_handler`); the daemon's CA from
    `KYTHIRA_METAL_HOST_CA` with `KYTHIRA_METAL_HOST_CA_KEY` (and
    `_CHAIN` for an intermediate), 501 without a key
    (`metal_enrollment_service_test`)
  - [x] 8b-3. Renewal over mutual TLS on the data members' uplink
    listener (`POST /kythira-metal/v1/host/renew/begin` and `/finish`,
    `serve_host_renewal`), the caller the one
    `urn:kythira:metal:host:<id>` its verified certificate names, under
    the serial on its record; the listener's client bundle
    (`KYTHIRA_METAL_UPLINK_TLS_CA`) must then hold the hosts' CA too
  - [x] 8b-4. The simulated hosts enrolling through the daemon: with a
    CA key, a data member's simulated environment enrolls each booted
    host through its handler (`simulated_environment::enroll_through`)
    with a TPM seeded from the host's serial, measuring the boot the
    registry expects (`simulated_tpm::set_pcr`); the operator registers
    its EK hash from `kythira-metal simulated-ek-hash <serial>`
    (`metal_module_test`). The container scenario enrolls this way with
    task 14a-2, which renews every host against a region's own CA
  - _Requirements: 6.1, 6.4, 6.6, 9.2_

- [x] 9. Checks before service
  - [x] 9a. Self-check report, per-role minimums, `failed` with the list;
    service layout minimums: named drives present, healthy and alone in
    their IOMMU groups; storage network function at the link minimum;
    cores and memory left after helm and boards (`host_checks.hpp`,
    `report_checks_command`, snapshot v6, simulated reports)
  - [x] 9b-1. The report's JSON form, signed by the host's enrolled TPM
    key and verified by the data layer against the certificate serial on
    the record; relayed by the boot node (`POST /v1/checks` on the boot
    surface, over the uplink) (`host_checks_wire.hpp`)
  - [x] 9b-2. The operator's `khold` storage link override down to the
    1 GbE floor (`UpdateHost` `StorageLinkMbps`, snapshot v7); the report
    in `DescribeHosts`
  - _Requirements: 7.1-7.3_

- [x] 10. Redfish, IPMI and manual drivers
  - Redfish with a pinned BMC certificate; `ipmitool -I lanplus -C 17`;
    manual operator tasks; recorded-exchange tests
  - [x] 10a. The `redfish` driver over a transport that carries the pin
    (`redfish_driver.hpp`): system discovery, reset types the BMC
    allows, one-time UEFI PXE or disk override, serial, TPM and Secure
    Boot inventory; BMC credentials unsealed with KMS `Decrypt`;
    recorded-exchange tests
  - [x] 10b. The `ipmi` driver: `ipmitool -I lanplus -C 17` as a child,
    the password through the environment, cipher suite 0 refused
    (`ipmi_driver.hpp`, `run_command`)
  - [x] 10c. The `manual` driver: the boot node posts the operator task
    on the step, `DescribeHosts` shows it as `PowerTask`, and
    `ConfirmPowerTask` finishes it; no deadline unless configured
  - [x] 10d. The drivers on the boot node: built per host from the
    snapshot, credentials unsealed there, the BMC certificate pinned
    (`bmc_drivers.hpp`, `cmd/metal_node/bmc_https.hpp`,
    `KYTHIRA_METAL_BMC_UNSEAL_ARN`, `KYTHIRA_METAL_IPMITOOL`)
  - _Requirements: 5.1-5.3, 5.5, 5.7, 16.5_

- [x] 11. Joining services and drains
  - EC2: placement exclusion for non-`in_service` hosts, scheduled
    events with deadlines, stop at the deadline (EC2 module change)
  - `DrainHost`'s opt-in `convert_local_volumes`: EC2 `convert_volume`
    (EC2 task 13a) for each local volume before the deadline stop, with
    a per-instance fallback to the default and a report of the instances
    not converted (EC2 open question 5)
  - khold `evacuate` and S3 re-placement asks with polling; refusals
    and forced drains
  - A storage `vm_host` with a service layout drained as a `vm_host` and
    as each service VM's service at once; service VM nodes handed to
    khold and S3 only once enrolled
  - _Requirements: 8.1-8.5, 10.1-10.7_
  - Done, metal's side: `service_link.hpp`. Each owning service (EC2,
    khold, S3; a storage `vm_host` is owned by EC2 and by the service of
    each service VM in its layout) offers three idempotent calls,
    `join`, `refresh` (state, rack, spine, power domain or layout
    changed: `cordoned` and later mean place nothing new) and `drain`
    (ask, then poll: `done`, `pending`, or `refused` when it would strand
    replicas). `service_agent` runs them on the leader each pass and
    finishes the `join` and `drain` steps: done when every owning service
    is, failed with the service's reason on a refusal. DrainHost,
    DeprovisionHost and ReprovisionHost take `Force` (never refused;
    history lists what was left degraded) and `DeadlineMinutes` (EC2's
    scheduled-event deadline from the drain's start, 24 hours by
    default), kept on the host record (snapshot version 4) until the goal
    ends. A drain step has no deadline of its own by default: it lasts as
    long as the data takes. The wire is one JSON `POST
    /kythira-metal/v1/host` over mutual TLS (`remote_host_service`; a
    service mounts `serve_link_request` over its own `host_service`);
    metal_node dials `KYTHIRA_METAL_SERVICE_ENDPOINTS` and, beside
    simulated hosts, uses `simulated_services` for the rest. The services'
    halves are their own tasks: S3 task 24 (blob nodes join on
    `in_service` + enrolled, background move on drain), EC2 tasks 7 and
    22 (placement exclusion, scheduled events, stop at the deadline,
    rack and spine on the server record), and khold's `evacuate`
    (khold-block-service tasks 10-11, 32 and 33). The "only once enrolled"
    check for a service VM is the service's: it sees the VM's own
    certificate (task 19).

- [x] 12. Wipe image and retirement
  - Revoke first; one-use wipe token; per-drive key destruction, NVMe
    Sanitize / ATA Secure Erase, sanitize log read-back; TPM clear;
    retirement and power off; lost-host retirement
  - _Requirements: 11.1-11.7, 13.1-13.2_
  - [x] 12a. The registry and the workflow: the certificate revoked on
    the way into `wiping` or `lost` (`revoked_serials`), a one-use wipe
    token drawn by the leader and carried in the wipe boot's
    provisioning file, the wipe image's per-drive report
    (`wipe_report.hpp`, `report_wipe_command`), drives listed for
    destruction, a TPM left uncleared failing the step, `RetireHost` on
    a lost host recording unwiped media; snapshot v8
  - [x] 12b. The wipe report over the boot surface (`POST /v1/wipe`) and
    the uplink (`/kythira-metal/v1/boot/wipe`), strict JSON with the
    token as hex, fuzzed (`wipe_wire.hpp`)
  - [x] 12c. The wipe image itself: NVMe Sanitize (crypto erase, else
    block erase) and ATA Secure Erase, the sanitize log read back, the
    TPM cleared under the lockout hierarchy, the report posted and
    retried, power off; the boot node's file carries `wipe_step`
    (`image_wipe.hpp`, `metal_wipe_image_test`)

- [x] 13. Reprovisioning and role changes
  - Includes `linux` `khold`/`s3_storage` to a `vm_host` running the same
    service in a service VM and back
  - An image upgrade asks khold and S3 `absence` and keeps the data
    drives; a role change rides on the goal, drains every owner, goes
    through `wiping` and boots the new role from there; `UpdateHost` no
    longer changes an enrolled host's role (`metal_reprovision_test`)
  - _Requirements: 12.1-12.4_

- [x] 14. Layer migrations
  - [x] 14-1. The gateway and front end apart from data: a registry link
    over the uplink (propose one command, read with the held index),
    served only to `KYTHIRA_METAL_FRONT_END_KEYS`; unit, fuzz and
    in-process module tests
  - [x] 14-2. Each layer co-located to independent and back under load in
    Docker and rootless Podman, checking no lost acknowledged change and
    no repeated power action; boot node handover between two boot nodes
    (`compose-layers.yml`, the scenario's layer-migration case)
  - _Requirements: 14.4, 15.3_

- [x] 14a. Seeding a new AZ or region from an existing AZ
  - [x] 14a-1. The registry's members move: `KYTHIRA_METAL_VOTERS` names
    the first voters, other data members wait as learners, and
    `AddRegistryMember` / `RemoveRegistryMember` /
    `DescribeRegistryMembers` move the data layer from a seed's members
    onto an AZ's own one member at a time (in-process module test)
  - [x] 14a-2a. The region cut-over check: each host record keeps its
    certificate's issuer (SHA-256 of the CA's public key; snapshot v11),
    `VerifyRegionCutover` lists the hosts not yet on a region's CA, the
    daemon issues with `KYTHIRA_METAL_HOST_CA_CERT` while
    `KYTHIRA_METAL_HOST_CA` holds both CAs, and simulated hosts renew on
    a schedule (`KYTHIRA_METAL_SIMULATED_RENEW_MS`; module test)
  - [x] 14a-2b. The two-AZ container scenario, cutting the link at every
    step (`compose-region.yml`): seeded, members joining, the seed
    leaving, hosts renewing onto the region's CA, then cut for good
  - An existing AZ's control plane runs a new AZ's metal data layer while
    only the boot layer runs locally; the new AZ's control plane is then
    built on its own hosts and the data layer migrated onto it
  - A region to be disconnected: control plane moved onto its own hosts,
    every host renewing against the region's own CA chain, checked
    before the link is cut; tested with two simulated AZs in Docker and
    rootless Podman, cutting the link at every step
  - _Requirements: 14.1-14.4_

- [ ] 15. QEMU end to end
  - OVMF with Secure Boot, `swtpm`, bridge in a network namespace,
    dnsmasq-backed boot node: discover, register, provision, enroll,
    drain, wipe and retire a storage host and a diskless host
  - [x] 15a-1. The boot node's own images: `KYTHIRA_METAL_DISCOVERY_IMAGE`
    and `KYTHIRA_METAL_WIPE_IMAGE` name them by digest (the boot layer
    had a slot for each and no daemon setting filled it), the wipe image
    defaulting to the discovery image, whose init also wipes
  - [x] 15a-2. One machine through its lifecycle in QEMU against the
    daemon (`tests/tools/lifecycle_boot_check.py`, Metal Module job
    `lifecycle`): discovered as unclaimed, registered from the report,
    provisioned, enrolled, checked, joined to khold, drained, wiped and
    retired, a `manual` host whose operator the harness plays. Still
    open in 15: the network-namespace bridge with dnsmasq, a diskless
    host, and the storage `vm_host` with service VMs
  - [x] 15b. The boot network and a diskless host
    (`tests/tools/network_boot_check.py`, Metal Module job `network`):
    a bridge in the harness's own network namespace, a router namespace
    whose dnsmasq gives addresses, and the boot node's dnsmasq child
    answering proxyDHCP and TFTP only. A storage `khold` host and a
    diskless `vm_host` (Intel IOMMU, no drive) netboot through it at once
    and go from discovery to retirement, the diskless host joined to and
    drained from EC2 and wiped of its TPM only. The metal kernel now
    turns the Intel IOMMU on by default, since a `vm_host`'s checks need
    IOMMU groups
  - [ ] 15c. A storage `vm_host` with khold and S3 service VMs (nested,
    emulated NVMe, `swtpm`): both enroll and join, survive a host reboot
    with no controller, drain, change layout and retire; `linux` khold to
    a khold service VM and back with no acknowledged write lost. Blocked:
    hull starting the service VMs is AntiKythera hull task 12 (unbuilt),
    a `vm_host` boots through the helm driver (task 16), and the
    no-lost-writes move needs khold's evacuate (as task 20b). The S3
    service VM's own boot and enrollment on its host's TPM is covered by
    task 7c-2's check
  - _Requirements: 16.4, 16.6_

- [ ] 16. Helm driver and antikythera hosts
  - The `helm` driver over the EC2 fleet link; enrollment through helm;
    end to end in harbor on tikhov on Clark's go
  - Decode helm's service VM reports (antikythera hull task 12e, AK
    #361): `service_vm_state` (kind 43: service, state, restarts,
    drives, socket split, pinned cpus, memory, storage network
    function) and `drive_sanitized` (kind 44: service, result, last
    Sanitize action, drive serial), and the two bytes
    `hardware_identity` gained in what were reserved bytes:
    `service_vms` (non-zero only with profile kvm) and `split` (0 when
    there are no service VMs)
  - PCR 15 for an antikythera host: metal pins it as the digest of its
    own text provisioning file, but an antikythera host's PCR 15 is the
    AKPV frame helm hands hull-init, with the boot epoch and sequence
    floor metal cannot predict. For those hosts take PCR 15 from the
    host's own attested enrollment in the current boot, and check the
    layout the frame carries against the host record's
  - Required by every storage `vm_host` with a service layout, so it
    comes before tasks 18-20
  - Split in building it: 16a PCR 15, 16b the EC2 half of the link
    (`host_power` through the outbox, helm's identity and service VM
    reports kept, an endpoint metal calls), 16c the metal half (the
    `helm` driver, the reports into the registry, sanitize through
    helm). EC2 had neither `host_power` nor anything metal could call
  - [x] 16a. PCR 15 from the host's attested quote. An antikythera
    host's policy never expects metal's text file in PCR 15: a card
    host's quote (helm's secure element) covers none, and a host whose
    helm keeps its keys in the host's TPM quotes PCR 15 and has the value
    recorded for the boot (`attest_provisioning`, host record
    `provisioning_pcr`, set at enrollment and renewal, cleared on every
    new boot, snapshot v15, `ProvisioningPcr` in the API). The S3 service
    VM's policy expects that value, and the VM sends the frame hull gave
    it (`host_frame`), which must measure to it, name the host and carry
    the record's running layout exactly (`service_vm_frame_fault`). The
    frame decoder moved to `akpv_frame.hpp` for the data layer to share.
    `service_vm_boot_check.py` now registers the host with custody `tpm`
    and extends PCR 15 with the frame itself before the init enrolls the
    host (`--measured`). Open on antikythera's side: a cardless `kvm`
    host has no source for hull's frame yet (hull boots before helm),
    and its helm must renew in each host boot before that boot's service
    VMs can enroll
  - [x] 16b. The EC2 half. `host_power` orders go through the server
    group's outbox under `k_host_power_command` (0x8015, the command
    number helm's `command_outcome` uses), body `[action, force]`, and
    take the server's next sequence number like any command, since helm
    claims mailbox and link record sequence numbers from one space. The
    signer turns one into a signed `HostPower` frame (checked against
    the recorded order by `store_envelope`), and the fleet sends it as
    link record `host_power` in order with the envelopes. The server
    record keeps helm's newest `hardware_identity`, the newest
    `service_vm_state` per service and the last 64 `drive_sanitized`
    reports apart from the report list (snapshot v4; v3 restores).
    `ec2_helm_relay.hpp` is what metal calls, `POST
    /kythira-ec2/v1/helm` with `Power`, `ServiceVm` (a signed
    `SERVICE_VM` command) and `Status`, idempotent by origin. Library
    only: `ec2_node`'s data layer (EC2 task 12a-1) hosts no server
    groups yet, so neither the relay nor the outbox runs in a daemon
    until it does. The
    antikythera-proto pin moved to AK 68b7afc for the new reports
  - [x] 16c-1. The `helm` driver and sanitize through helm
    (`helm_driver.hpp`): power orders through the relay named by step and
    action, helm's refusals as the step's error, `read_state` from helm's
    link, `set_next_boot` a no-op; `helm_drive_sanitizer` orders a
    `SERVICE_VM` sanitize per service VM holding a released drive and
    finishes on hull's results. `metal_node` builds both from
    `KYTHIRA_METAL_HELM_RELAY` and now ticks a `sanitize_agent` on the
    leader (task 19 built it but nothing ran it). Nothing answers the
    relay until `ec2_node`'s data layer hosts the server groups, so helm
    steps fail and sanitize steps wait in a running region until then
  - [x] 16c-2. helm's reports into the host record. The leader's
    `helm_report_agent` asks the relay about each antikythera host at
    most once a minute and records what changed (`report_helm_command`,
    kind 26; host record `helm`, snapshot v16): helm's profile, key
    custody, service VM count, socket split byte and each service VM's
    state and restarts, each change an event in the host's history.
    `helm_faults` says where helm and the record disagree (custody; once
    the host is past booting, the layout's service VMs, a refused split
    on a mixed layout, a service VM not running), and `DescribeHosts`
    shows both as `Helm`. Nothing acts on a fault yet: task 21c is where
    custody from helm decides trust
  - [x] 16c-3. The records helm boots from (antikythera hull task 13a's
    `service_vm_layout`, link 36, and host-model-profiles task 5's
    `boot_image` version 2). The relay signs and stores both as outbox
    frames, like the power policy: `ServiceVmLayout` (a new generation
    only when the lines change; no lines removes the service VMs) and
    `BootImage` (a new assignment version only when the descriptor or
    profile changes; version 2 when a profile is named), each shown by
    `Status`. A `vm_host` image record carries antikythera's signed hull
    `HostImage` descriptor (whose digest must be the record's) and the
    model profile's SHA-256 (`PutImage` `Descriptor`, `ProfileSha256`;
    snapshot v19): one image record per release and model, so the
    host's image names its model. The leader's `helm_records_agent`
    sends each antikythera host its running layout (`vm_host` only) and
    its image's descriptor and profile whenever they change, after a
    failure, and every 10 minutes, between the workflow engine and the
    boot agent so a host entering `booting` has them before the boot's
    power order. The antikythera-proto pin moved to AK b99140d for record
    36. EC2 also refuses the BlueField-2 mailbox MAC 02:41:4b:4d:42:01
    for an interface, chosen or allocated. Not here: the release
    pipeline registering those image records (it registers metal's own
    kinds only), and a per-host model apart from its image record.
    Later (antikythera storage-vm-nvme task 6d): a `vm_host` image
    record may also carry the signed `HostImage` descriptor of the
    storage VM image its release ships beside the hull (kind
    storage_vm 7, its own digest; `PutImage` `StorageVmDescriptor`,
    needs `Descriptor`; snapshot v20), and the agent sends it as a
    second `BootImage`, with no profile, which the relay keeps beside
    the hull's because it keys assignments by image kind

- [ ] 17. Real hardware run
  - One Redfish host through the whole lifecycle on Clark's go
  - _Requirements: 16.5_

Tasks 18-20 come from the storage service VM amendment (Requirement 17,
Clark 2026-12-08). The merged registry already allows a storage
`vm_host` (`registry.hpp` `placement_fault`); these add the layout to it.

- [x] 18. Service layouts in the registry and API
  - Layout in the host record (service, drive serials, cores, memory,
    storage network function), appended to the record codec without
    renumbering; validation (storage class, `vm_host`, TPM present, one
    service VM per service, a drive in at most one service VM)
  - `UpdateHostLayout` and layout fields on `RegisterHost` /
    `ProvisionHost`, IAM action, CLI; property tests extended
  - Layout rendered into the provisioning file as hull configuration
    lines, measured with the rest of it (PCR 15)
  - _Requirements: 1.1, 2.2, 17.1-17.3, 17.7_
  - Done: `service_layout.hpp` (service VMs with drive serials, a Linux
    CPU list, memory in MiB and `vf <pci>/<n>` or `port <pci>`; the
    `mixed` flag; `layout_fault`, the codec and `render_service_vm_lines`).
    The registry keeps it on the host (snapshot version 3; appended to
    the host commands after the rack, so older entries decode) and
    refuses it on anything but a storage `vm_host`, an S3 service VM on a
    host without a TPM (17.5), a second VM of one service, a drive or CPU
    in two VMs, and two VMs on one function. `UpdateHostLayout` is its
    own `metal:` action (read_write keys); `RegisterHost` and
    `ProvisionHost` take `Layout` (ProvisionHost commits the layout and
    then the goal under derived tokens, and needs `UpdateHostLayout` as
    well). The provisioning file ends with the `service-vm` lines and
    `service-vm-mixed` (hull-host-agent design "Service VMs"; memory as
    `<MiB>M`), so PCR 15 covers the layout. Until task 19's layout-change
    workflow, a layout changes only before enrollment or while drained;
    the socket split behind `mixed` is checked at boot by task 19.

- [x] 19. Service VM enrollment and joining
  - Enrollment of an S3 service VM through the vTPM with the host's
    expected PCRs plus the service VM image's; certificate with the
    `:service:s3_storage` URI; renewal. khold service VMs enroll through
    `ak-khold`'s `cert_request` and need nothing here. Both nodes take
    their server identity and failure domains from the host record
  - Layout change workflow: drain the affected service VMs, sanitize
    released drives, apply at the next boot with the 12.3 check and an
    EC2 `system-reboot` event on mixed hosts
  - Dedicated by default (EC2 sees zero capacity); `mixed` opt-in
    validated against the socket split (two sockets, service VMs on the
    drives' socket, locked node-local memory, strict IOMMU, tenants on
    the other socket), refused otherwise and rechecked at every boot
  - Simulated driver and container job cases
  - _Requirements: 8.5, 17.5-17.8, 17.11_

- [x] 19a. Layout changes and the socket split
  - Done: an `UpdateHostLayout` after enrollment is staged on the host
    record (`PendingLayout`) and applied when the host next enters
    `booting`, so that boot's measured provisioning file carries it;
    before enrollment it still applies at once, and while the host boots
    it is refused. On a host in service the change sets the `relayout`
    goal (never settable by SetGoal), which takes the reprovision path:
    cordon, drain, `drained`, boot, back to service. Its drain step
    drains only the services whose service VM the change removes or
    takes a drive from (`changed_services`) and asks every other owning
    service the new idempotent `absence` call: Requirement 12.3's "can
    you do without this host for one reboot", which EC2 answers on a
    mixed host by publishing a `system-reboot` scheduled event with the
    drain window's deadline. A refusal fails the step. In `drained` a
    new `sanitize` step runs hull's sanitize mode on every drive the
    change takes from a service VM (`released_drives`, a drive moved to
    the other service included) before the boot that hands it on;
    `sanitize_agent` finishes it over a `drive_sanitizer` (helm's
    `service_vm` mailbox command, task 16), simulated hosts finish it
    themselves. A service whose VM the change dropped is told the host
    is `retired` for it. The socket split is `socket_split_fault`
    against a `host_topology` the checks report with every boot
    (`report_topology_command`, kind 19): a mixed layout a known
    topology does not allow is refused, and the checks of a mixed host
    fail when this boot's topology is missing or no longer meets it.
    Snapshot version 5. The dedicated default (17.8) is task 11's
    `dedicated()` view. Who reports the topology on real hosts is task
    9's checks (hull-init, hull-host-agent 11.10)
  - _Requirements: 17.7, 17.8, 17.11, 12.3_

- [x] 19b. S3 service VM enrollment
  - The enrollment half of task 19 above
  - _Requirements: 8.5, 17.5, 17.6_
  - Done: an S3 service VM enrolls with the same begin and finish as a
    host, naming its service (`service` in the JSON requests): the
    host's EK through hull's TPM proxy, its own fresh AK, and a policy
    of the host's pinned firmware PCRs, image PCR 11 and provisioning
    PCR 15 plus PCR 13 (`extra_files_pcr`) for the helm guest and service
    VM images measured beside hull (`service_vm_policy`, pinning
    nothing). The CSR is `CN=kythira-metal-host-<id>-service-s3_storage`
    and the certificate carries only
    `urn:kythira:metal:host:<id>:service:s3_storage`, never the host's or
    the antikythera server's name; it renews with the VM's AK like a
    host's. `service_vm_enrollment.hpp` admits it only once the host
    has enrolled in this boot (state `checking` or later, firmware
    pinned) and its running layout has an S3 VM, which is what keeps a
    VM from enrolling as its host: both quote the same PCRs, but a
    host's enrollment is begun only in `booting` or `enrolling`, before
    hull starts any service VM. A khold VM is refused (it enrolls via
    `ak-khold`'s `cert_request`). Its node takes server identity and
    failure domains from the host (task 11's view). Left for task 5b,
    which serves enrollment: the session's `(host, service)` key and
    PCR 13 from the image catalog (task 7 records it when it publishes
    a hull image with its extra files)

- [ ] 20. Bare metal to service VM migration tests
  - `linux` khold host to a `vm_host` with a khold service VM and back,
    and the same for S3, under load in Docker and rootless Podman with
    simulated hosts; no lost acknowledged write; cold-start graph entries
    for service VM nodes
  - _Requirements: 12.4, 16.6, 17.9, 17.10_

- [x] 20a. The moves, metal's side
  - Done: `metal_layout_change_test` moves a bare-metal khold host and a
    bare-metal S3 host each to a `vm_host` whose service VM owns its
    drives and back, over simulated services: drained before each move,
    wiped (a role change since task 13), taken on again after as the same
    host and rack, and EC2 told the host is gone once it is no longer a
    `vm_host`. The container scenario
    (`metal_lifecycle_scenario_test`, Docker and rootless Podman) runs
    the same moves through the admin API with a member killed on each
    leg. The service agent now tells every service that owned a host as
    last told and owns it no more, whether a layout or a role change took
    it. `config/cold_start_graph.yaml` has `khold_service_vm` and
    `s3_service_vm` (tier 1, planned); az-cold-start task 19 adds their
    check rules
  - _Requirements: 12.4, 17.9, 17.10_

- [ ] 20b. The moves under load
  - Real khold and S3 nodes on both sides of each move under write load,
    with no lost acknowledged write. Waits on the services' halves: S3
    task 24 (blob nodes join and re-place on drain) and khold's
    `evacuate` (khold-block-service tasks 10-11, 32 and 33)
  - _Requirements: 12.4, 16.6_

- [ ] 21. Hosted trust levels for antikythera `kvm` hosts
  - `trust::hosted_tpm` and `trust::hosted_software`; enrollment reads
    `key_custody` from the host's hardware identity (antikythera report
    kind 3, non-zero exactly with profile `kvm`) and fails on a mismatch;
    `open_enrollment_window` allows an antikythera host whose last
    identity says profile `kvm` with custody `software`;
    `POST /v1/enroll/window` and `POST /v1/enroll/renew/window`;
    the quote's PCR selection for `hosted_tpm` (0-7, 11, 13, 15)
  - Placement: `trust: tpm` requirement on instance types, tenants and
    volume classes in EC2 and khold placement; per-host operator flag
    for `hosted_software` `vm_host` work
  - antikythera side: helm's window enrollment client (helm-kvm-guests
    task 7) speaks the two window endpoints
  - [x] 21a. The trust levels in the registry, enrollment and service
    links: `key_custody` (`none`, `tpm`, `software`) on the host record,
    antikythera hosts only and changed only before enrollment, taken by
    `RegisterHost`/`UpdateHost` `KeyCustody` until the helm driver (task
    16) feeds it from the hardware identity; `trust::hosted_tpm` and
    `trust::hosted_software`, recorded at enrolling to checking and
    cleared with the certificate; a `tpm` custody's quote covers PCRs
    0-7, 11, 13 and 15 (PCR 13 from its image, 0-7 pinned at the first
    attested boot); a `software` custody may open a window and a TPM
    enrollment fails it; `UpdateHost` `AllowHostedSoftware`; the service
    link's host view carries `Trust` and `AllowHostedSoftware`, and
    `service_host_view::eligible(requires_tpm)` is the placement rule;
    snapshot version 13
  - [x] 21b. Window enrollment served: `POST /v1/enroll/window`
    (`{host_id, mac, csr}`, from a registered MAC, inside the window, in
    `booting` or `enrolling`; relayed by the boot node as the TPM calls
    are), the window used up, trust `window` or `hosted_software`; renewal
    at `/kythira-metal/v1/host/renew/window` over mutual TLS for the same
    key only (the CSR's SPKI hash equals the presented certificate's);
    the console fingerprint confirmation (Requirement 6.2):
    `OpenEnrollmentWindow` `ConfirmFingerprint` (on by default), the new
    `ConfirmEnrollmentWindow` (`HostId`, `Fingerprint`), and a window
    that waits enrolls only the confirmed key; snapshot version 14
  - [ ] 21c. Placement in the services: `trust: tpm` on EC2 instance
    types and tenants and on khold volume classes, read through
    `eligible`; and the custody from helm's hardware identity (report
    kind 3) once the helm driver (task 16) carries it
  - _Requirements: 6.7, 6.8, 6.9_

- [x] 22. Enrollment finds an antikythera host by its endorsement key
  - `POST /v1/enroll/begin` with `"host_id": 0` (and no `service`) looks
    up the one `antikythera` host whose registered EK hash is the
    presented EK's (`detail::antikythera_host_by_ek`), and the challenge
    then carries `"host_id": N` (`tpm_challenge::host_id`, optional and
    positive in the JSON). Everything after the lookup is the named
    begin's: boot node, custody, state and policy checks, then the
    credential challenge, which proves the caller holds the EK. No match
    is `unknown_host` (404); Kythira hosts are never looked up, because
    their role image is served to one host and names it. The registry
    already refuses one EK on two hosts; the lookup refuses that too
    rather than pick one
  - Not covered: a window enrollment (`/v1/enroll/window`) still names
    its host. Finding a window host by MAC needs a CSR that names no
    host and is the antikythera helm window client's step (helm-kvm-guests
    task 7b); a card's helm enrolls through the TPM path with its
    software endorsement key today
  - antikythera side: helm begins with ID 0 when its helm.conf names no
    `server-id` and keeps the ID it learns in its sealed enrollment
    record (antikythera server-provisioning task 8)
  - _Requirements: 6.10_
