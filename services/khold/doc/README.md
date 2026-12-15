# khold documentation

khold is Kythira's block server for antikythera network volumes
(`.kiro/specs/khold-block-service/`). These pages are for whoever runs
it and whoever changes it. The module's own `README.md` one level up
lists every source file and test.

| Page | What it covers |
|---|---|
| [configuration.md](configuration.md) | `khold_node` settings, files it shares with `ak-khold`, ports, certificates, roles |
| [sizing.md](sizing.md) | the layers and how to size them, striping and the choice of `G`, thin provisioning, overcommit settings and alarms, capacity reports |
| [failures.md](failures.md) | what khold does when a drive, a disk read, a member, a server, a link or the controller fails, and what the operator sees |
| [migrations.md](migrations.md) | runbooks: moving a volume between co-located and split layouts, between hold and khold, and between hold wire versions 1 and 2 |
| [hold-parity.md](hold-parity.md) | the parity table with hold (Requirement 19) |
| [measurements.md](measurements.md) | measured rows and what is not measured yet |
