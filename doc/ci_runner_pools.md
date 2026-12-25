# CI runner pools

Kythira's x86-64 jobs have two places to run:

| Pool | Label | Slots | Notes |
|---|---|---|---|
| bit63 | `bit63` | 13 (the ARC scale set's max) | Self-hosted on reliant, shared with bit63-org/antikythera. Reaches the LAN build cache, so a warm build is fast. No rootless Podman. |
| GitHub-hosted | `ubuntu-24.04` | 60 (Team plan) | Organization-wide concurrency limit, shared with arm64 jobs. Free for this public repository. Uses the OCI build cache. |

`main` CI runs on bit63 (`vars.KYTHIRA_X64_RUNNER || 'bit63'`, see
`doc/ci_build_cache.md`). Everything else used to as well, which left the
hosted pool nearly idle while thirteen bit63 slots carried everything. By
December 2026 bit63 ran about a day behind and GitHub's 24-hour queue limit
cancelled pull-request jobs still waiting for it. So **background runs and
same-repository pull requests split across both pools**.

## Pull requests

Every workflow that runs x86-64 jobs on bit63 for a pull request (`ci.yml`
and the module workflows: composite-node, dynamodb, hsm, iam, kinesis, kms,
ledger, redis, sns, sqs) starts with a `pick-runner` job. Each job that would
run on bit63 asks it for a pool by name: matrix legs get one name each
(`bt-clang++-18`, `tidy-3`, `legs-redis`, ...), so a wide matrix spreads.
A stacked pull request names only the jobs it will run.

- **Pushes** skip the picker and keep bit63: main's runs write the LAN build
  cache that bit63 jobs read. The reserve below keeps a bit63 slot free for
  them.
- **Forks** skip it too and keep GitHub-hosted runners, as before.
- A job sent to a hosted runner gets that pool's usual handling: the hosted
  timeouts (the bit63 limits apply only when the job is really on bit63), a
  24 GiB swapfile (`.github/actions/hosted-swap`, as in Build & Test since
  #981), and the OCI bucket as its build cache, written with the
  create-only pull-request key. Main writes the bucket too, so it stays warm.
- Every placed job runs on `!cancelled()`, so a failed or skipped picker
  leaves it on its usual runner. A skipped required check would count as
  passing.
- A pull request reads at most 10 runs per repository and status (44 API
  calls), against 30 for a background run, because the job token's limit is
  1,000 calls an hour per repository and pull requests pick far more often.

## What counts as background

A scheduled or manually dispatched run of:

| Workflow | Jobs placed | Picked in |
|---|---|---|
| `nightly.yml` | x86_64 build, publish | `gate` |
| `tidy-audit.yml` | the six uncached shards, the report | `pick-runner` |
| `container-tests.yml` | the docker leg (podman is always hosted) | `pick-runner` |

`prune-actions-caches.yml` makes API calls only and runs after every closed
pull request, so it always uses a hosted runner.

The module workflows' picker also splits their scheduled and dispatched
runs.

Not split, on purpose:

- **Push-to-`main` runs** of `ci.yml` and the module workflows. They write the
  LAN build cache that bit63 jobs read; on a hosted runner they would warm
  only the OCI cache.
- **`cache-cluster-measure.yml`**, which measures the LAN cache itself.
- **`real-cloud-tests.yml`**, which always runs hosted. Its jobs call five
  clouds' APIs and end in leak audits that must reach them; the bit63 pods
  have no `gcloud` and their DNS fails transiently, so the 2026-12-21
  weekly run, placed on an idle bit63, could not audit Azure or shrink the
  GCP test MIG.
- **`cancel-stale-runs.yml`**, which always runs hosted. It exists to clear
  bit63's queue, so on bit63 it waited behind that queue and every sweep
  was cancelled before it started (2026-12-24 to 12-25).
- **`perf-cloud.yml` and `coap-flake-measure.yml`**, whose results depend on
  the machine they ran on. Mixing pools between runs would make them
  incomparable.
- antikythera. It has no scheduled or dispatched work; its pull-request CI is
  on bit63 and its kernel tests need a GitHub VM. Its jobs do count toward
  bit63's load below.

A pull request that touches one of the background workflow files runs it,
and its jobs are split like any other pull request's.

## How a pool is chosen

`scripts/pick-runner.py`, through `.github/actions/pick-runner`, runs in a
small job on the hosted pool before the work starts. It lists the queued and
in-progress runs of every repository sharing bit63 and counts their jobs by
label: `bit63` for bit63, any `ubuntu-*` for hosted. Then it places each job
in turn, counting each placement as queued for the next:

1. bit63, if it has a free slot beyond the **reserve** (default 1) kept for
   main's CI;
2. otherwise hosted, if it has a free slot;
3. otherwise whichever has the shorter backlog per slot, with a tie going to
   bit63 for its warm cache.

A pool seen running more jobs than its configured slots is taken to have that
many. Only the first 30 runs per repository and status are read in detail;
past that, queued counts are scaled up to the run total. Jobs held back by
`needs:` also report `queued` in the API, so both backlogs read high, by
roughly the same amount.

The picker never fails a run. If one repository can't be read it is left out.
If none can, jobs alternate between the pools. If the script itself fails,
every job keeps its usual runner. The step summary of the picking job shows
the load it saw and where each job went.

## Settings

All are optional repository variables.

| Variable | Default | Effect |
|---|---|---|
| `KYTHIRA_BACKGROUND_POOLS` | `auto` | `off`: background jobs use the usual runner. A label such as `ubuntu-24.04`: pin every background job to it. |
| `KYTHIRA_PR_POOLS` | `auto` | The same, for pull requests. `off` puts them all back on bit63. |
| `KYTHIRA_SHARED_RUNNER_REPOS` | `bit63-org/kythira bit63-org/antikythera` | Repositories whose jobs count toward bit63's load. |
| `KYTHIRA_BIT63_CAPACITY` | `13` | bit63 slots. Raise it with the scale set's `maxRunners`. |
| `KYTHIRA_HOSTED_CAPACITY` | `60` | Hosted slots to assume (the Team plan's limit). |
| `KYTHIRA_BIT63_RESERVE` | `1` | bit63 slots placed jobs leave free for main. |

The existing kill switch still wins. With `KYTHIRA_X64_RUNNER=ubuntu-24.04`,
the default runner is no longer bit63, so the picker leaves every job on it.
Fork pull requests are never placed on bit63.

## Adding a workflow

1. Give it a cheap first job on `ubuntu-24.04` with `actions: read`, a sparse
   checkout of `.github/actions/pick-runner` and `scripts/pick-runner.py`,
   and a `pick-runner` step listing the job names to place. Copy
   `tidy-audit.yml`'s `pick-runner` job.
2. Make each placed job `needs:` it and use
   `runs-on: ${{ fromJSON(needs.<job>.outputs.runners || '{}')['<name>'] || <usual expression> }}`.
3. Pin to bit63, with the action's `pin-self-hosted` input, any job that needs
   the LAN or more memory or disk than a hosted runner has. ci.yml pins
   Coverage (its instrumented Debug build fills a hosted disk) and the
   stdexec full suite (its build loses hosted runners) this way.
