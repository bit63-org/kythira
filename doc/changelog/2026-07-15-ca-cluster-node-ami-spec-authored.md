- **`ca-cluster-node-ami` spec authored** (not yet implemented) — a
  Packer-based build pipeline for a golden, secret-free AMI with
  `ca_cluster_node` and its systemd unit pre-installed, resolving the
  "(baked into an AMI, e.g. via Packer)" placeholder already referenced by
  `docker/ca_cluster_node/README.md`'s Path 3,
  `docker/ca_cluster_node/ecs-task-definitions/README.md`'s automated
  alternative, and `tests/ca_cluster_node_real_ec2_test.cpp`'s
  `KYTHIRA_EC2_TEST_AMI` env var — all three assumed this AMI existed with
  no template or script actually producing it. The binary is extracted
  from `docker/ca_cluster_node/Dockerfile`'s existing `builder` stage
  (`docker create`/`cp`) rather than recompiled independently, so there
  remains exactly one place that knows how to build `ca_cluster_node` from
  source; the source AMI is Ubuntu 24.04 (matching the Dockerfile's
  runtime stage) rather than Amazon Linux 2023, to avoid a glibc ABI
  mismatch; no secrets are baked in (unseal passphrase, auth token, RPC
  bootstrap credentials stay injected per-instance at launch time,
  unchanged from today's manual systemd-install flow). CI wiring follows
  the existing `real-cloud-tests.yml` three-level toggle model and
  `scripts/ci-cloud-credentials/` bundle pattern, gated independently of
  the existing `ca-cluster-node` bundle since every AMI build leaves a
  billable AMI/snapshot behind. Full spec at
  `.kiro/specs/ca-cluster-node-ami/`; draft PR #44.
