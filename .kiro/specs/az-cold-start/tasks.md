# Implementation Plan

Depends on `metal-host-lifecycle` (registry, boot layer, drivers,
enrollment), the EC2 module (servers, signing, placement), khold
(attachments, fencing), the virtual HSM (node unseal), the CA, and
`ec2-controller-scale` Requirement 8 (mass-silence suspension). Pairs with
antikythera's `.kiro/specs/cold-start/`. Each task is one PR unless
noted.

- [x] 1. Cold-start graph and CI check
  - `config/cold_start_graph.yaml` for the components that exist today
    and the planned ones marked `planned`; `tools/cold_start_graph/`
    checker (cycles, tier inversions, missing module declarations);
    CI job on every PR; rendering for the runbook
  - _Requirements: 1.1-1.5, 14.5_

- [x] 2. Registry fields for tiers, power domains and slots
  - Tier, power domain, slot, per-domain watt budget and per-host
    inrush in the metal registry; slot assignment that respects the
    budget; policy push to helm and BMCs; settings check for BMC
    power-restore
  - _Requirements: 5.1, 5.2, 5.5, 5.6, 5.7_
  - [x] 2a. Registry and admin API (December 28, 2026). Each host has
    a tier (storage roles 1, `vm_host` 3 by default), its own power
    domain or its rack's, and an inrush (`SetHostPowerOn`); power domain
    records carry a watt budget and hosts per slot (`PutPowerDomain`,
    catalog). Slots are not stored: the registry works them out from
    the state alone, hosts of one domain and tier in id order, each in
    the lowest slot with room for one more host and its inrush, so every
    replica and every restored snapshot holds the same slots; a host
    leaving moves those after it up. `SetHostPowerOn` and
    `PutPowerDomain` refuse a host drawing more than its domain's
    budget alone; a rack moved into such a domain gets its own slot per
    host and is flagged instead. The policy is `tier_delay[tier] + slot
    × 5 s + jitter` (jitter 0-2 s from the host id, whole seconds),
    `always_off` once retired or lost. `report_power_policy_command`
    keeps what the BMC holds, and `DescribeHosts` shows the slot, the
    policy, the BMC's report and the settings check's fault. The
    Requirement 5.2 timings are the defaults, not yet settable
  - [x] 2b. Push and re-check (December 29, 2026). Each pass, after its
    power steps, the boot agent makes the BMC calls it owes, at most 8 a
    pass (`power_policy_task_for`): it sets the policy when the BMC has
    none from metal or the policy changed (a slot, tier or domain moved),
    sets it again 5 minutes after a try that a new set can mend (a
    driver error, or a restore setting or delay the BMC holds at another
    value), and reads every BMC again after 24 hours for the settings
    check. A BMC with no restore setting or no delay is reported and not
    set again. What it finds goes to `report_power_policy_command`; a
    boot node apart gets its calls and reports over the uplink
    (`GET /kythira-metal/v1/boot/power-policies`,
    `POST /kythira-metal/v1/boot/power-policy`, decoded strictly, with
    fuzz cases). Manual hosts have no BMC to call.
  - [x] 2c. Helm hosts get their policy over the fleet link (antikythera
    link 24 `power_policy`) once metal 16's helm relay is on main.
    Done (December 29, 2026). The EC2 relay's `PowerPolicy` op stores a
    signed `power_policy` frame (a new version only when the timing
    changes) that the fleet sends on every connection; helm answers
    nothing and keeps the newest. The boot agent now owes `helm` hosts
    the same calls as BMC hosts: the `helm` driver gives the relay the
    host's tier and metal's whole wait (the tier delay up to helm's
    1800 s, the rest in one-second slots, no jitter of its own, since
    metal already spread its hosts), and reads back what the EC2 module
    holds. helm cannot keep a host off after power returns or wait over
    an hour, so those policies are reported as faults. The uplink's
    power policy tasks carry the tier. No time floor and no `keep_image`
    yet (helm's LKG promotion needs metal to know the host booted that
    image and passed its checks).

- [x] 3. Delayed power-on in the Redfish and IPMI drivers
  - Power-restore setting plus delayed power-on where the BMC offers it;
    the `simulated` driver applies the same policy
  - _Requirements: 5.3, 5.4_
  - Done (December 28, 2026): `host_power::apply_power_policy` and
    `read_power_policy` (metal `workflow.hpp`; the policy types and the
    check in `registry.hpp`, where task 2 keeps them). Redfish PATCHes
    `PowerRestorePolicy` and, where the system shows it,
    `PowerOnDelaySeconds`; IPMI runs `chassis policy` and has no delay;
    `simulated` holds both and `simulated_fleet::restore_power` applies
    them. `power_policy_fault` is the Requirement 5.7 settings check: a
    host that should wait behind a BMC with no delay is reported, not
    held off (holding it off would need the control plane). The delay is
    whole seconds, jitter included, worked out by task 2. Dell iDRAC's
    BIOS `AcPwrRcvryDelay` attributes are not used: a vendor path for
    BMCs without `PowerOnDelaySeconds` can follow if real hosts need it

- [x] 4. LKG boot for Kythira host image hosts
  - Boot-cache partition, LKG promotion after quote and checks, keep two;
    boot LKG when unchanged or boot layer unreachable for 30 s; amend
    metal Requirement 4 in its spec
  - QEMU test: boot with the boot layer down
  - _Requirements: 4.1-4.4_
  - [x] 4a. The copy, the check and the sealed keys
    (`image_boot_cache.hpp`, the boot node's `GET /v1/lkg?host=<id>`,
    `kythira-metal-image`; metal Requirement 4.7 amended)
    - Drive 0 (lowest serial), when blank, gets a GPT: a 1 GiB EFI system
      partition `kythira-boot-cache` (FAT32) and `kythira-data`, which a
      storage role's data file system now uses. A drive that already
      holds a whole-drive ext4 is left alone (that host netboots until its
      next wipe), and an image without mkfs.fat or a vfat kernel lays out
      nothing.
    - The LKG is `\EFI\BOOT\BOOTX64.EFI` with its provisioning file and a
      marker credential in `BOOTX64.EFI.extra.d/`, so firmware boots it
      with no boot entry to manage and systemd-stub hands the init the
      same file it was promoted with (the same PCR 15). The host's boot
      order puts the cache before the network; the workflow's power steps
      already set a one-time network boot, so every planned boot netboots.
    - Promotion happens after enrollment and the self-checks were taken,
      and only when the boot node still names this image and file. A
      different image's copy moves to `previous/`; two copies, never more.
    - A cached boot asks the boot node for up to 30 s. Its own copy: boot
      on, enroll and run. The previous copy: swap, rewrite its
      provisioning file, reboot (a rollback with no download). Anything
      else: move the copy aside (no loader left) and reboot, so the
      firmware netboots. No answer: unseal the keys and run with the last
      certificate, without posting self-checks.
    - Decision: the cached enrollment's key values are sealed in the TPM
      under the owner storage key to PCRs 7, 11 and 15, not written to
      disk in the clear. The FAT partition is readable by anyone holding
      the drive, and the TLS key is a primary made from those values, so
      plain values plus the machine would make the host's key. PCRs 0
      and 2 are left out so a firmware update does not strand a copy; the
      wipe image's TPM clear makes every sealed copy useless. If the keys
      do not unseal, the host waits for its boot node, retrying every
      30 s, rather than powering off.
    - The boot node's answer carries the provisioning file and its
      digest (never a wipe token: a wiping host is told `wipe`), and the
      FAT record is only a hint: everything it names is checked against
      the boot node or the TPM before use.
  - [x] 4b. The image build (mkfs.fat in the host image, vfat and the
    code pages in the kernel) and the QEMU test: a host promoted to LKG,
    the boot node stopped, the machine powered on from its cache and
    serving with its last certificate; then an image change netboots.
    Done (December 29, 2026): `build.sh --mkfat` (host images only;
    `/usr/sbin/mkfs.fat` by default when present), the kernel's EFI
    partition table, FAT, VFAT and code pages 437 and ISO 8859-1, and
    `lifecycle_boot_check.py` `check_outage`. After the netbooted host
    is in service and its image is its last-known-good, the node and
    the machine lose power. The machine comes back first, disk-first in
    its boot order, waits 30 s for a boot node and serves TLS with the
    same certificate serial. Then the node comes back, and the next
    boot from the copy is answered, enrolls again in place (task 10a)
    and the host is still in service, with no netboot. The image change
    is covered by `decide`'s unit tests in 4a, not in QEMU: it would
    need a second signed image in the test.

- [ ] 5. Pinned instances and standing sets in EC2
  - `PinnedForColdStart`, `ec2:PinInstanceForColdStart`, control-plane
    account list; standing-set builder, generation, signing and outbox;
    set refreshed before a pinned change completes; adoption of
    standing-started instances on reconnect
  - Property tests: generation monotonic across leader changes
  - _Requirements: 2.1-2.3, 2.7, 3.1_

- [ ] 6. Power-domain placement for pinned replicas
  - No power domain with a majority of a group's pinned replicas;
    refusal of placements and retirements that break it, with recorded
    forcing
  - _Requirements: 2.4, 2.6_

- [ ] 7. Standing attachments in khold
  - Attachment flag that survives power loss; reconnect with the same ID
    and generation without the controller; fencing unchanged
  - Sim case: all replicas and the initiator lose power, controller absent
  - _Requirements: 2.5, 6.4_

- [x] 8. Bootstrap intermediate and identity certificates
  - CA bootstrap intermediate (5 years), 400-day identity certificates
    restricted to the bootstrap tier's Raft, unseal and CA traffic;
    ordinary intermediate rotation; offline root procedure documented
  - _Requirements: 3.4, 9.4_
  - Done (December 2, 2026): the CA library issues intermediates and
    bootstrap identity certificates (#1048); `ca_cluster_node
    --ca-hierarchy` signs with two replicated intermediates instead of
    its root (#1050); Raft peers enroll as bootstrap identities, the root
    can sit offline on a detached token, and the offline-root runbook is
    in `docker/ca_cluster_node/README.md` (#1051)

- [x] 9. HSM node unseal from instance secrets
  - Shares delivered as instance secrets; operator unseal kept as
    break-glass; test with every pinned HSM replica restarted at once
  - _Requirements: 3.3, 9.5_
  - Done (November 29, 2026, #1049): the HSM reads its share from the
    host's instance secret, operator unseal stays as break-glass, and
    three pinned replicas restart at once with empty disks and unseal
    from instance secrets alone. Putting the shares into a pinned
    instance's standing record is the EC2 controller's part of task 5

- [x] 10. Re-enrollment of expired hosts in service
  - Attested re-enrollment without a lifecycle change; `trust = window`
    hosts listed for the operator
  - _Requirements: 9.1-9.3_
  - [x] 10a. Re-enrollment in place (December 28, 2026)
    - A host in any state that holds a certificate (`checking` to
      `drained`) begins and finishes a TPM enrollment as a host in
      `enrolling` does: the same endorsement key check, credential
      activation and quote against the same policy. Its state is left
      as it is; `set_certificate_command` records the new serial and
      the new boot's attestation key, which must be the key the open
      session was begun with. Any boot of an enrolled host may do this,
      not only one whose certificate expired: the quote is as fresh as
      a first enrollment's, and the 4b outage test needs it for a host
      whose certificate is still valid.
    - A quote of a changed boot cordons an `in_service` host and fails
      any other, as at renewal, and issues nothing. A software-custody
      antikythera host is refused without being failed.
    - A host whose trust is `window` or `hosted_software` gets a new
      window from the operator while it holds a certificate and enrolls
      through it in place, which uses the window up. A TPM host gets no
      window once enrolled.
    - A self-check report from a host that holds a certificate outside
      `checking` is answered `done` and not recorded: it took its checks
      when it entered service, and nothing is open to take them.
  - [x] 10b. List `trust = window` hosts with expired certificates for the
    operator, in task 12's recovery report. Done with 12a (December 29,
    2026): when recovery mode ends, the in-service hosts still silent
    whose trust is `window` or `hosted_software` are kept as
    `DescribeRecovery`'s `AwaitingEnrollmentWindow`, and each gets an
    event saying it waits for the operator to open a window. Such a host
    has no TPM to enroll again with by itself (10a).

- [x] 11. Time floor and time-source checks
  - Commit every 10 minutes; refuse issuing below the floor or more than
    5 minutes ahead; time sources declared in the graph; skew metrics
  - _Requirements: 10.1-10.5_

- [ ] 12. Recovery mode
  - Entry on start-up mass silence or `BeginRecovery`; withheld actions;
    exit at 95 % reported, 30 minutes, or `EndRecovery`; hand-off to the
    rate-limited silence rules; events and metrics. Shared by the EC2
    controller, khold controller library and metal
  - _Requirements: 6.2, 6.3, 7.1-7.5_
  - Core `raft::recovery_mode` is done (#1018). Still open: holding one
    in the EC2 controller, the khold controller library and the metal
    registry, which waits for those services to reach main
  - [x] 12a. The metal registry (December 29, 2026)
    - Held in the registry (`recovery_record`, snapshot 18, commands 30
      and 31), not in the leader's memory as `raft::recovery_mode` is: a
      cold start is when leaders change most, and a new leader must not
      forget that the fleet is still coming back. It uses that class's
      config and entry and exit reasons, on the registry clock.
    - Entry (7.1): the workflow engine's first pass on a new leader
      begins it when more than 5 % of in-service hosts have no link. A
      host's link to metal is its boot node, which is seen every minute
      (on its fetch when apart, and now on its power pass when beside
      the data layer); one not seen for 3 minutes makes its hosts
      unlinked. A boot node with no record gives no evidence and its
      hosts count as linked. `BeginRecovery` starts a drill.
    - Withheld (7.2), in `plan`: no host fails for a missed step
      deadline, and no drain starts (`in_service → cordoned`,
      `cordoned → draining`). A step's own failure still fails the host.
      Metal declares nothing lost and opens no window by itself, so the
      other withheld actions have nothing to hold here.
    - Exit (7.4): 95 % of in-service hosts reported since it began (an
      event from the host's own request: enrollment, in place after a
      reboot by task 10a, renewal, checks or discovery), its time ran out
      (default 30 minutes from its start), or `EndRecovery`. The
      in-service hosts still silent are recorded, each with an event
      (7.5). Metal has no silence rules to hand them to; instead a step
      under way when recovery ended gets its whole deadline again from
      the end, so the hosts it held do not all fail at the next pass.
    - `DescribeRecovery` shows whether it holds, why, how many hosts have
      reported, and the last exit with the hosts still silent.
    - Task 10's window-host list: of the hosts still silent, those that
      enrolled through a window are listed apart
      (`AwaitingEnrollmentWindow`), since they cannot enroll again until
      the operator opens one. The registry keeps no certificate expiry,
      so these are the silent window hosts, not only the expired ones.
    - Not yet: exporting it as metrics (metal exports none yet), and a
      host that booted from its cached copy while its boot node was down
      contacts metal again only at its next renewal or reboot, so it can
      be listed as still silent though it serves.
  - [x] 12b. The khold controller library (January 2, 2027)
    - Held in the controller (`controller/controller.hpp`, "Recovery
      mode"), in the leader's memory, not committed: each controller
      starts on a volume group's new leader, and 7.1 says to judge when it
      starts. A new leader that still finds the fleet coming back enters
      again from what it sees, and its 30 minutes count from its own
      start; a drill ends with its leader's term. A rebuild within one
      leadership (a failed commit) keeps it.
    - Entry (7.1): `HostedController::take_leadership` starts it from the
      host's link evidence (`set_links`). In ec2_node a storage server is
      linked when the server group has it up, connected and seen in the
      last 60 seconds (`server_linked`); the records still say connected
      after a power loss, but the last time seen is from before it. A
      server the group has no record of gives no evidence and counts as
      linked, and a host that passes none never enters. The servers in
      service are those registered and not declared lost. `begin_recovery`
      starts a drill.
    - Withheld (6.2, 7.2), in `schedule`: no replacement for a failed
      store, a lag, a drain or a full drive. A replica on a server the
      operator declared lost, and `move_replica`, still move: 7.2 holds
      the controller's own actions. Drains and declarations are still
      accepted and committed; only the moves wait. Layouts, attaches,
      snapshots and migrations carry on (7.3): they need the servers they
      touch to answer.
    - Exit (7.4): 95 % of the servers in service sent the controller any
      report since it began, its time ran out (default 30 minutes), or
      `end_recovery`. The servers still silent are listed in the exit
      event. khold replaces nothing for silence alone; a silent server is
      replaced once its groups' leaders have held it lagging for the
      resync window, so at the exit every lag clock restarts, and the
      replicas held lagging all along move one window later, within each
      server's rebuild allowance, not all at the next tick.
    - Events and metrics (7.5): `take_recovery_events` (entries and exits,
      with the servers still silent), which the hosted controller hands to
      `set_recovery_events`; ec2_node logs them and exports
      `khold_recovery_active`, `_servers_in_service`, `_servers_reported`,
      `_servers_silent`, `_replacements_held`, `_entries` and `_exits`.
    - Not yet: an admin call for `BeginRecovery`/`EndRecovery` on khold's
      controller in ec2_node (they are library calls, reached through
      `HostedController::call`); that and `DescribeRecovery` go with 12c
      and task 14.
  - [ ] 12c. The EC2 controller.

- [ ] 13. Customer instance restart after a cold start
  - Restart waves per cell, priority order, instance-store rules,
    `system-reboot` events, hand-off of unreported hosts
  - _Requirements: 8.1-8.5_

- [ ] 14. `DescribeRecovery` and the timeline report
  - _Requirements: 13.1-13.3_

- [ ] 15. Simulated AZ cold-start suite
  - `tests/docker_chaos/az_cold_start/`: the full scenario and every
    fault case; Docker and rootless Podman; runs on PRs that touch the
    graph's components
  - _Requirements: 3.5, 6.1, 6.5, 6.6, 11.1-11.3, 14.1, 14.2_

- [ ] 16. Break-glass snapshots and `kythira-coldstart restore`
  - Hourly encrypted exports off the AZ, 7-day retention; restore onto
    seed machines or a neighbour AZ; loss report; refusal while the
    original quorum is reachable; migration back onto pinned instances
  - _Requirements: 6.3, 12.1-12.4_

- [ ] 17. Weekly QEMU cold-start run
  - Scheduled workflow; phase durations against Requirement 3.6
  - _Requirements: 3.6, 14.3_

- [x] 18. Runbook and real-hardware drill procedure
  - `doc/runbooks/az-cold-start.md`; the drill runs only on Clark's go
  - _Requirements: 14.4, 14.6_

- [x] 19. Service VM nodes in the cold-start graph
  - Graph entries and CI check rules for khold and S3 service VMs
    (`metal-host-lifecycle` Requirement 17); tier-0 service VM accepted
    only with an operator opt-in and local-state dependencies; service VM
    images in the hull LKG set; a simulated cold-start case with storage
    in service VMs on tier 1
  - _Requirements: 1.6, 4.6, 6.6_
  - Done (December 28, 2026): components take `service_vm: true` and,
    at tier 0 only, `opt_in: true`. The new `service-vm` rule holds a
    service VM to restarting locally and needing `hull` and the new
    `service_vm_images` component (Requirement 4.6, planned until
    antikythera packs the images into the LKG set), and refuses a tier-0
    one without the opt-in; the existing `tier0-local` rule already holds
    any tier-0 component to local-state needs, so it covers the rest of
    Requirement 1.6. The S3 service VM now needs the new
    `hull_tpm_proxy` component. Both service VMs stay `planned`: no
    production host gets a service VM layout yet.
  - The checker's `--simulate [--dead NAME]` runs a graph-level cold
    start: each tier starts at its Requirement 5.2 power-on delay, a
    component serves 10 s after its first retry (Requirement 6.5's 1 s
    to 30 s backoff, no jitter) that finds its needs serving, and a dead
    component takes down only what needs it. The tests run it on the
    repository's graph, with storage in service VMs on tier 1: both VMs
    serve, tier 0 is serving within Requirement 3.6's 10 minutes, and
    losing the TPM proxy loses only the S3 service VM. Running real
    containers through a cold start stays task 15's.
