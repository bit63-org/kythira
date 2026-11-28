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

## Layers

A node runs any non-empty subset of `gateway`, `front_end`, `data` and
`boot`, named in `KYTHIRA_METAL_ROLES` (unset: all four). The boot layer
is stateless and runs on the hosts' LAN; the others may run anywhere it
can reach. `include/kythira/metal/metal_roles.hpp` parses the variable and
holds the start-time check.

## What is here

| Path | What | Task |
|---|---|---|
| `include/kythira/metal/metal_roles.hpp` | `KYTHIRA_METAL_ROLES`, the per-layer plan and the start-time check | 1 |
| `cmd/metal_node/` | the daemon; a placeholder whose `--self-test` checks the role set and whose `--roles` prints the layers it would run, until the registry and boot layer serve | 1 |

## Core pieces used

| From core | Used for |
|---|---|
| `kythira_core_headers` | the public headers: `raft/layer_roles.hpp`, `raft/service_module.hpp`; later SigV4, the authorizer, the CA and the multi-raft host |
| `OpenSSL::Crypto` | SigV4, TPM attestation, certificates |
| `cmake/kythira_test_helpers.cmake` | `add_raft_completion_test`, `kythira_scale_test_timeouts()` |

## What a split into its own repository would still need

Nothing beyond the other modules' list (services/README.md): the module
includes only core public headers, and the boundary list is empty.

## Tests

Every module test carries the labels `metal` and `metal-module`:

```
ctest --test-dir build -L '^metal$' --output-on-failure
```
